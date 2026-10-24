#include "Core/CodeBeautifier.h"
#include "Core/JavaScriptSyntax.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::printf("FAIL line %d: %s\n", __LINE__, #value); ++failures; } } while (0)

static size_t newline(std::string_view text, size_t at) {
    if (text[at] == '\r') return at + 1 < text.size() && text[at + 1] == '\n' ? 2 : 1;
    if (text[at] == '\n') return 1;
    if (at + 2 < text.size() && text.substr(at, 2) == "\xe2\x80" &&
        (static_cast<unsigned char>(text[at + 2]) == 0xa8 || static_cast<unsigned char>(text[at + 2]) == 0xa9)) return 3;
    return 0;
}
static size_t lines(std::string_view text, bool trailing) {
    if (text.empty()) return trailing ? 1 : 0;
    size_t result = 1;
    for (size_t i = 0; i < text.size();) {
        if (const auto n = newline(text, i)) { i += n; if (trailing || i < text.size()) ++result; }
        else ++i;
    }
    return result;
}
static std::string structure(const ds::JavaScriptSyntaxTree& parsed) {
    char* value = ts_node_string(parsed.root());
    std::string result = value ? value : "";
    std::free(value);
    return result;
}
static void inspect(const std::string& source, const ds::CodeFormatResult& result) {
    CHECK(result.complete);
    if (!result.complete) { std::printf("DIAGNOSTIC: %s\n", result.diagnostic.c_str()); return; }
    CHECK(result.diagnostic.empty());
    CHECK(result.lineSource.size() == lines(result.text, false));
    CHECK(result.lineSourceByte.size() == result.lineSource.size());
    size_t previousSource = 0, previousOutput = 0;
    for (const auto& span : result.spans) {
        CHECK(span.length > 0);
        CHECK(span.sourceByte >= previousSource && span.outputByte >= previousOutput);
        CHECK(size_t(span.sourceByte) + span.length <= source.size());
        CHECK(size_t(span.outputByte) + span.length <= result.text.size());
        CHECK(source.substr(span.sourceByte, span.length) == result.text.substr(span.outputByte, span.length));
        for (size_t i = previousOutput; i < span.outputByte; ++i)
            CHECK(result.text[i] == ' ' || result.text[i] == '\n');
        previousSource = size_t(span.sourceByte) + span.length;
        previousOutput = size_t(span.outputByte) + span.length;
    }
    std::vector<size_t> sourceLines{0};
    for (size_t i = 0; i < source.size();) {
        if (const auto count = newline(source, i)) { i += count; sourceLines.push_back(i); }
        else ++i;
    }
    for (size_t i = 0; i < result.lineSource.size(); ++i) {
        CHECK(result.lineSourceByte[i] <= source.size());
        CHECK(result.lineSourceByte[i] == source.size() ||
              (static_cast<unsigned char>(source[result.lineSourceByte[i]]) & 0xc0) != 0x80);
        CHECK(result.lineSource[i] == static_cast<size_t>(std::upper_bound(sourceLines.begin(), sourceLines.end(), result.lineSourceByte[i]) - sourceLines.begin()));
    }
    const auto originalTree = ds::ParseJavaScriptSyntax(source);
    const auto outputTree = ds::ParseJavaScriptSyntax(result.text);
    CHECK(originalTree.ok() && originalTree.errorCount == 0);
    CHECK(outputTree.ok() && outputTree.errorCount == 0);
    if (originalTree.ok() && outputTree.ok()) CHECK(structure(originalTree) == structure(outputTree));
    const auto again = ds::BeautifyJavaScript(result.text);
    CHECK(again.complete);
    if (again.text != result.text) {
        size_t at = 0;
        while (at < again.text.size() && at < result.text.size() && again.text[at] == result.text[at]) ++at;
        const size_t begin = at > 120 ? at - 120 : 0;
        std::printf("NON-IDEMPOTENT byte %zu\nFIRST:\n%.500s\nSECOND:\n%.500s\n", at, result.text.c_str() + begin, again.text.c_str() + begin);
    }
    CHECK(again.text == result.text);
}
static void failed(const ds::CodeFormatResult& result) {
    CHECK(!result.complete && !result.diagnostic.empty());
    CHECK(result.text.empty() && result.spans.empty() && result.lineSource.empty() && result.lineSourceByte.empty());
}
static int exportFormat(const char* input, const char* output) {
    std::ifstream stream(input, std::ios::binary);
    if (!stream) return 2;
    const std::string source((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    const auto result = ds::BeautifyJavaScript(source);
    if (!result.complete) { std::fprintf(stderr, "%s\n", result.diagnostic.c_str()); return 1; }
    inspect(source, result);
    if (failures) return 1;
    std::ofstream formatted(output, std::ios::binary);
    formatted << result.text;
    std::ofstream maps(std::string(output) + ".map.json", std::ios::binary);
    maps << "{\"spans\":[";
    for (size_t i = 0; i < result.spans.size(); ++i) {
        const auto& s = result.spans[i];
        if (i) maps << ',';
        maps << '[' << s.outputByte << ',' << s.sourceByte << ',' << s.length << ']';
    }
    maps << "],\"lineSource\":[";
    for (size_t i = 0; i < result.lineSource.size(); ++i) { if (i) maps << ','; maps << result.lineSource[i]; }
    maps << "],\"lineSourceByte\":[";
    for (size_t i = 0; i < result.lineSourceByte.size(); ++i) { if (i) maps << ','; maps << result.lineSourceByte[i]; }
    maps << "]}\n";
    if (!formatted || !maps) return 2;
    std::printf("FORMATTED %zu bytes -> %zu bytes, %zu lines, %zu exact source spans\n", source.size(), result.text.size(), result.lineSource.size(), result.spans.size());
    return 0;
}
int main(int argc, char** argv) {
    if (argc == 3) return exportFormat(argv[1], argv[2]);
    const std::vector<std::string> sources = {
        "", " \t\r\n ", "const text='some text';function f(x){if(x){return text;}else{return null;}}f(1);",
        "function f(){return\n{value:1}}function g(){return/*\n*/{value:2}}",
        "async function f(x){await x;return async (v)=>v+1}function g(){let n=1;n\n++n;return n}",
        "const a=/[{};\\/]+/gi;const b=`raw {;\\n ${function(){return /x+/;}()} \\` tail`;",
        "for(let i=0;i<3;i++){for(;;){break}do{i++}while(i<2)}",
        "#!/usr/bin/env node\n// hello\nconst object={one:1,two:[2,3],method(){return this.one}};",
        "const value=1 .toString();const n=a + +b - -c;const d=a / /x/.test(s);",
        "const x={a:1,b:2,c:3,d:4,e:5,f:6,g:7,h:8,i:9,j:10,k:11,l:12,m:13,n:14};",
        "call(function(){return {one:1,two:2}},[1,2,3]);",
        "call((()=>{return 1})());",
        "switch(x){case 1:a();break;case 2:{b();break}default:c()}try{f()}catch(e){g(e)}finally{h()}",
        "const node=<main attr='x'><span>{value}</span> text </main>;",
        "const raw=`one\r\ntwo\rthree\nfour\xe2\x80\xa8" "five\xe2\x80\xa9" "six`;\xe2\x80\xa8" "function f(){return raw}",
        "const text='a\xe2\x80\xa8" "b';//comment\xe2\x80\xa9" "function f(){return text}",
        "const\xc2\xa0x=1;const\xe2\x80\x80y=2;",
        "const object={first: function(){return 1},second: function(){return 2}};"
    };
    for (const auto& source : sources) inspect(source, ds::BeautifyJavaScript(source));
    CHECK(ds::BeautifyJavaScript("for(let i=0;i<3;i++){use(i)}").text.find("for (let i = 0; i < 3; i++)") != std::string::npos);
    const std::string conditional = "function f(url){const object={key:url};return null==url?null:url}";
    const auto conditionalFormat = ds::BeautifyJavaScript(conditional);
    inspect(conditional, conditionalFormat);
    CHECK(conditionalFormat.text.find("return null == url ? null : url") != std::string::npos);
    CHECK(conditionalFormat.text.find("key: url") != std::string::npos);
    CHECK(conditionalFormat.text.find("key : url") == std::string::npos);
    failed(ds::BeautifyJavaScript("function broken( {"));
    ds::CodeFormatOptions options;
    options.maxInputBytes = 2; failed(ds::BeautifyJavaScript("let x=1", options));
    options = {}; options.maxOutputBytes = 3; failed(ds::BeautifyJavaScript("let x=1", options));
    options = {}; options.maxOutputLines = 1; failed(ds::BeautifyJavaScript("let x=1;let y=2;", options));
    options = {}; options.cancelled = [] { return true; }; failed(ds::BeautifyJavaScript("let x=1", options));
    options = {}; options.cancelled = []() -> bool { throw std::runtime_error("cancel"); };
    failed(ds::BeautifyJavaScript("let x=1", options));
    std::printf("javascript_beautifier_test: %s (%d failures)\n", failures ? "failed" : "passed", failures);
    return failures ? 1 : 0;
}
