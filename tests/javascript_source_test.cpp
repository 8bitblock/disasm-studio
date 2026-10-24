#include "Core/JavaScriptSource.h"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace ds;

static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::printf("FAIL %d: %s\n", __LINE__, #value); ++failures; } } while (0)

static size_t lineCount(const std::string& text) {
    return size_t(std::count(text.begin(), text.end(), '\n')) + (!text.empty() && text.back() != '\n');
}
static void parallel(const JavaScriptSourceResult& result) {
    CHECK(result.lineSource.size() == lineCount(result.pythonText));
    CHECK(result.lineSourceByte.size() == result.lineSource.size());
    for (uint32_t line : result.lineSource) CHECK(line <= result.sourceLineCount || line == 0);
}

int main(int argc, char** argv) {
    const std::string source =
        "function greeting(name) {\n"
        "    const stringsss = \"this is some text\";\n"
        "    if (name === \"\") return stringsss;\n"
        "    return stringsss + \": \" + name;\n"
        "}\n"
        "function sum(count) {\n"
        "    let total = 0;\n"
        "    for (let i = 0; i < count; i++) {\n"
        "        if (i === 2) continue;\n"
        "        total += i;\n"
        "    }\n"
        "    return total;\n"
        "}\n"
        "function countNames(names) {\n"
        "    let count = 0;\n"
        "    for (const name of names) {\n"
        "        if (name.length > 0) count++;\n"
        "    }\n"
        "    return count;\n"
        "}\n"
        "function countdown(count) {\n"
        "    const values = [];\n"
        "    while (count > 0) {\n"
        "        values.push(count);\n"
        "        count -= 1;\n"
        "    }\n"
        "    return values;\n"
        "}\n"
        "function punctuation() {\n"
        "    return \"https://host/a/*b*/; x && y, z->q; quote: \\\"yes\\\"; slash: \\\\\";\n"
        "}\n"
        "function escaped() { return 'a\\n\\x41\\u0042\\u{1f600}\\0\\q'; }\n"
        "function templateText() { return `one\ntwo \\`quoted\\` \\${data}`; }\n"
        "function logical(first, second) { return first() && second(); }\n"
        "function equality(a, b) { return a === b; }\n"
        "function returnLine() { return\n42; }\n"
        "function methodOrder(obj, arg) { return obj.method(arg()); }\n"
        "function propertyOrder(obj, key, rhs) { obj[key()] += rhs(); return obj; }\n"
        "function setOrder(obj, key, rhs) { obj[key()] = rhs(); return obj; }\n"
        "function shadow() { let x = 1; { let x = 2; } return x; }\n"
        "function varRepeat() { var x = 3; var x; return x; }\n"
        "function undefinedArg(undefined) { return undefined; }\n"
        "function fallthrough() { let x = 1; }\n"
        "function rawTab() { return 'a\tb' + `c\td`; }\n"
        "export function exported(name) { return name; }\n"
        "export const exportedText = \"module text\";\n"
        "export let exportedCount = 1; exportedCount = 2;\n";
    JavaScriptSourceResult translated = TranslateJavaScriptToPython(source);
    if (!translated.complete) {
        for (const auto& diag : translated.diagnostics)
            std::printf("Unexpected source diagnostic at %u: %s\n", diag.sourceLine, diag.message.c_str());
    }
    CHECK(translated.complete);
    parallel(translated);
    CHECK(translated.pythonText.find("stringsss = \"this is some text\"") != std::string::npos);
    CHECK(translated.pythonText.find("js_strict_equal(name, \"\")") != std::string::npos);
    CHECK(translated.pythonText.find("for name in js_iterable(names):") != std::string::npos);
    CHECK(translated.pythonText.find("js_and(lambda: first(), lambda: second())") != std::string::npos);
    CHECK(translated.pythonText.find("js_call_method(obj, \"method\", lambda: [arg()])") != std::string::npos);
    CHECK(translated.pythonText.find("js_update(obj, key(), \"+=\", lambda: rhs())") != std::string::npos);
    CHECK(translated.pythonText.find("js_set(obj, key(), lambda: rhs())") != std::string::npos);
    CHECK(translated.functions.size() == 19);
    CHECK(translated.pythonText.find("js_export(\"exportedText\", lambda: exportedText)") != std::string::npos);
    CHECK(!translated.functions.empty() && translated.functions.front().name == "greeting");
    CHECK(!translated.functions.empty() && translated.functions.front().sourceLine == 1);
    CHECK(!translated.functions.empty() && translated.functions.front().endLine == 5);
    const size_t assignment = translated.pythonText.find("    stringsss =");
    CHECK(assignment != std::string::npos);
    if (assignment != std::string::npos) {
        const size_t line = size_t(std::count(translated.pythonText.begin(), translated.pythonText.begin() + assignment, '\n'));
        CHECK(translated.lineSource[line] == 2);
    }

    for (const std::string& supported : {
        "const pattern = /[;{}]foo\\/bar/gi;\nconst kept = \"after regex\";",
        "const text = `before ${`nested ${value}`} after`;\nconst kept = \"after template\";",
        "const arrow = (x) => { return x + 1; };\nconst kept = \"after arrow\";",
        "const object = {a: 1};\nconst kept = \"after object\";",
        "try { run(); } catch (error) { log(error); }\nconst kept = \"after try\";",
        "function duplicate(a, a) { return a; }\nconst kept = \"after duplicate\";",
        "let outer = 1; function update() { outer++; }\nconst kept = \"after closure\";",
    }) {
        auto result = TranslateJavaScriptToPython(supported);
        CHECK(result.complete && result.diagnostics.empty());
        CHECK(result.engine == "tree-sitter");
        CHECK(result.pythonText.find("kept = \"after ") != std::string::npos);
        parallel(result);
    }
    for (const std::string& malformed : {"let text = 'unterminated", "/* unterminated", "let pattern = /unterminated", "const malformed = 1.2.3;"}) {
        auto result = TranslateJavaScriptToPython(malformed);
        CHECK(!result.complete && !result.diagnostics.empty()); parallel(result);
    }
    {
        auto result = TranslateJavaScriptToPython("function empty() { const x = () => 1; }\n");
        CHECK(result.complete);
        CHECK(result.functions.size() == 2);
        parallel(result);
    }
    {
        const std::string simple = "let value = \"hello\";\n";
        JavaScriptSourceOptions options;
        options.maxSourceBytes = 2;
        CHECK(!TranslateJavaScriptToPython(simple, options).complete);
        options = {}; options.maxTokens = 2;
        CHECK(!TranslateJavaScriptToPython(simple, options).complete);
        options = {}; options.maxOutputLines = 0;
        CHECK(!TranslateJavaScriptToPython(simple, options).complete);
        options = {}; options.maxOutputLines = 1;
        CHECK(!TranslateJavaScriptToPython(simple, options).complete);
        options = {}; options.maxOutputLines = 4;
        const auto limited = TranslateJavaScriptToPython("function f() { return 1; }", options);
        CHECK(!limited.complete && limited.pythonText.find("def f") == std::string::npos);
        parallel(limited);
        options = {}; options.maxNesting = 2;
        CHECK(!TranslateJavaScriptToPython("let value = (((((1)))));", options).complete);
        options = {}; options.cancelled = [] { return true; };
        CHECK(!TranslateJavaScriptToPython(simple, options).complete);
    }
    {
        auto result = TranslateJavaScriptToPython("\xef\xbb\xbf// heading\r\nconst first='one';\r\nconst second=\"two\";\r\n");
        CHECK(result.complete);
        CHECK(result.sourceLineCount == 4);
        CHECK(result.lineSource.size() == 5 && result.lineSource[3] == 2 && result.lineSource[4] == 3);
        parallel(result);
    }
    {
        const auto whitespace = TranslateJavaScriptToPython("const\xc2\xa0x=1;");
        CHECK(whitespace.complete && whitespace.pythonText.find("\nx = 1\n") != std::string::npos);
        const auto separator = TranslateJavaScriptToPython("function f(){ return\xe2\x80\xa8x; }");
        CHECK(separator.complete && separator.sourceLineCount == 2);
        parallel(whitespace); parallel(separator);
    }
    {
        const auto destructured = TranslateJavaScriptToPython("const {app, BrowserWindow} = require('electron');\nconst text='kept';");
        CHECK(destructured.complete && destructured.diagnostics.empty());
        CHECK(destructured.pythonText.find("js_destructure(") != std::string::npos);
        CHECK(destructured.pythonText.find("text = \"kept\"") != std::string::npos);
        parallel(destructured);
    }

    if (failures) { std::printf("%d JavaScript source checks failed\n", failures); return 1; }
    if (argc == 2 && std::string(argv[1]) == "--emit-python") {
        std::printf("%s", translated.pythonText.c_str()); return 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--emit-budget-fixtures") {
        for (size_t limit = 0; limit < 20; ++limit) {
            JavaScriptSourceOptions options;
            options.maxOutputLines = limit;
            const auto result = TranslateJavaScriptToPython(
                "let before = 1; function f(x) { if(x) { return 1; } else { return 2; } } let after = 2;", options);
            parallel(result);
            std::printf("%s\n", result.pythonText.c_str());
        }
        return failures ? 1 : 0;
    }
    std::printf("javascript_source_test: all checks passed\n");
    return 0;
}
