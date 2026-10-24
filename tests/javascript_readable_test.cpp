#include "Core/JavaScriptSource.h"
#include <algorithm>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

using namespace ds;
static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #value); ++failures; } } while (false)

static const std::string source = "const unicodeMarker = '\xc3\xa9';\n" R"JS(
function greeting(name) { const stringsss = "this is some text"; return stringsss + ": " + name; }
function repeatText(text, count) { let result = ""; for (let i = 0; i < count; i++) { result += text; } return result; }
function sum(values) { let result = 0; for (const value of values) { result += value; } return result; }
function countDown(count) { let result = 0; while (count > 0) { result += count; count--; } return result; }
function double(value) { return value * 2; }
function callTwice(value) { return double(value) + double(value); }
function choose(value) { return value > 0 ? "positive" : "other"; }
function same(left, right) { return left === right; }
function loose(left, right) { return left == right; }
function andValue(left, right) { return left && right; }
function orValue(left, right) { return left || right; }
function lazyAnd(first, second) { return first() && second(); }
function lazyOr(first, second) { return first() || second(); }
function coalesce(first, second) { return first() ?? second(); }
function methodOrder(obj, arg) { return obj.method(arg()); }
function factoryOrder(make, arg) { return make().method(arg()); }
function propertyOrder(obj, key, rhs) { obj[key()] += rhs(); return obj.value; }
function optionalMethod(obj, arg) { return obj?.method(arg()); }
function shadow(value) { let result = value; { let result = 99; result += 1; } return result; }
function userNames(js_add, js_truthy, js_call) { return js_add + js_truthy + js_call; }
function userCallable(js_add, value) { return js_add(value); }
function literalText() { return "// /* ; { } helper js_call( 'quoted' \"double\" \\ slash\n\u00e9\u{1f642}"; }
function templateText() { return `line one
  line two \`quoted\` \${literal}`; }
function forFinally(count) { let result = ""; for (let i = 0; i < count; i++) { try { if (i === 1) continue; result += "B"; } finally { result += "F"; } } return result; }
function switchFall(value) { let result = ""; switch (value) { case 0: result += "a"; case 1: result += "b"; break; default: result = "z"; } return result; }
function simpleChoice(value) { switch (value) { case 0: return "zero"; case 1: return "one"; default: return "other"; } }
function variableBound(count) { let result = 0; for (let i = 0; i < count; i++) { count -= 1; result += i; } return result; }
function counterWrite(count) { let result = 0; for (let i = 0; i < count; i++) { i += 1; result += i; } return result; }
)JS";
static const std::string edgeSource = R"JS(
function range(x) { return x; }
function rangeShadowLoop(n) { let result = 0; for (let i = 0; i < n; i++) result += i; return result; }
function unsignedShift(x) { x >>>= 1; return x; }
function numericReceiver() { return 1 .toString(); }
function defaults(value = "fallback", ...rest) { return value; }
const outer = function inner(n) { return n ? inner(n - 1) : 1; };
var replacement = 0; var replacement = function() { return 1; }; use(replacement);
let self = self;
)JS";

static std::string quote(const std::string& value) {
    std::string out = "\"";
    for (unsigned char c : value) {
        if (c == '\\' || c == '"') { out += '\\'; out += static_cast<char>(c); }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 32) { char text[7]; std::snprintf(text, sizeof(text), "\\u%04x", c); out += text; }
        else out += static_cast<char>(c);
    }
    return out + '"';
}
static size_t lineCount(const std::string& text) {
    return size_t(std::count(text.begin(), text.end(), '\n')) + (!text.empty() && text.back() != '\n');
}
static void checkMap(const JavaScriptSourceResult& result, const std::string& input) {
    CHECK(result.lineSource.size() == lineCount(result.pythonText));
    CHECK(result.lineSourceByte.size() == result.lineSource.size());
    for (size_t i = 0; i < result.lineSource.size(); ++i) {
        const auto line = result.lineSource[i], byte = result.lineSourceByte[i];
        CHECK(line <= result.sourceLineCount && byte <= input.size());
        if (line && byte <= input.size()) {
            CHECK(line == size_t(std::count(input.begin(), input.begin() + byte, '\n')) + 1);
            CHECK(byte == input.size() || (static_cast<unsigned char>(input[byte]) & 0xc0) != 0x80);
        }
    }
    for (const auto& function : result.functions) {
        CHECK(function.startByte < function.endByte && function.endByte <= input.size());
        CHECK(function.pythonLine && function.pythonLine <= function.pythonEndLine && function.pythonEndLine <= result.lineSource.size());
        if (function.pythonLine && function.pythonLine <= result.lineSource.size()) {
            CHECK(result.lineSourceByte[function.pythonLine - 1] == function.startByte);
            CHECK(result.lineSource[function.pythonLine - 1] == function.sourceLine);
        }
    }
}
static std::string functionText(const JavaScriptSourceResult& result, const std::string& name) {
    auto found = std::find_if(result.functions.begin(), result.functions.end(), [&](const auto& fn) { return fn.name == name; });
    if (found == result.functions.end()) { CHECK(false); return {}; }
    size_t line = 1, first = 0, last = result.pythonText.size();
    for (size_t i = 0; i < result.pythonText.size(); ++i) if (result.pythonText[i] == '\n') {
        if (++line == found->pythonLine) first = i + 1;
        if (line == found->pythonEndLine + 1) { last = i + 1; break; }
    }
    return result.pythonText.substr(first, last - first);
}
static void emitReport(const JavaScriptSourceResult& result) {
    std::printf("{\"complete\":%s,\"sourceLines\":%u,\"lineSource\":[", result.complete ? "true" : "false", result.sourceLineCount);
    for (size_t i = 0; i < result.lineSource.size(); ++i) std::printf("%s%u", i ? "," : "", result.lineSource[i]);
    std::printf("],\"lineSourceByte\":[");
    for (size_t i = 0; i < result.lineSourceByte.size(); ++i) std::printf("%s%u", i ? "," : "", result.lineSourceByte[i]);
    std::printf("],\"functions\":[");
    for (size_t i = 0; i < result.functions.size(); ++i) {
        const auto& fn = result.functions[i];
        std::printf("%s{\"name\":%s,\"line\":%u,\"endLine\":%u,\"startByte\":%u,\"endByte\":%u,\"pythonLine\":%u,\"pythonEndLine\":%u}",
            i ? "," : "", quote(fn.name).c_str(), fn.sourceLine, fn.endLine, fn.startByte, fn.endByte, fn.pythonLine, fn.pythonEndLine);
    }
    std::printf("],\"presentationNotes\":[");
    for (size_t i = 0; i < result.presentationNotes.size(); ++i) std::printf("%s%s", i ? "," : "", quote(result.presentationNotes[i]).c_str());
    std::printf("]}\n");
}

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--translate-readable") {
        JavaScriptSourceOptions translateOptions;
        translateOptions.pythonStyle = JavaScriptPythonStyle::Readable;
        const auto translated = TranslateJavaScriptToPython(argv[2], translateOptions);
        std::printf("%s", translated.pythonText.c_str());
        return translated.complete ? 0 : 1;
    }
    JavaScriptSourceOptions options;
    CHECK(options.pythonStyle == JavaScriptPythonStyle::Detailed);
    const auto defaultDetailed = TranslateJavaScriptToPython(source);
    options.pythonStyle = JavaScriptPythonStyle::Detailed;
    const auto detailed = TranslateJavaScriptToPython(source, options);
    CHECK(defaultDetailed.pythonText == detailed.pythonText);
    CHECK(detailed.pythonStyle == JavaScriptPythonStyle::Detailed);
    options.pythonStyle = JavaScriptPythonStyle::Readable;
    const auto readable = TranslateJavaScriptToPython(source, options);
    CHECK(readable.pythonStyle == JavaScriptPythonStyle::Readable);
    CHECK(readable.complete && readable.diagnostics.empty() && readable.unsupportedSyntaxNodes == 0);
    CHECK(!readable.presentationNotes.empty());
    checkMap(readable, source);
    std::vector<std::pair<uint32_t, uint32_t>> detailedRanges, readableRanges;
    for (const auto& fn : detailed.functions) detailedRanges.emplace_back(fn.startByte, fn.endByte);
    for (const auto& fn : readable.functions) readableRanges.emplace_back(fn.startByte, fn.endByte);
    std::sort(detailedRanges.begin(), detailedRanges.end()); std::sort(readableRanges.begin(), readableRanges.end());
    CHECK(detailedRanges == readableRanges && readable.functions.size() == 28);
    CHECK(readable.pythonText.find("def greeting(") != std::string::npos);
    CHECK(readable.pythonText.find("stringsss = \"this is some text\"") != std::string::npos);
    CHECK(functionText(readable, "greeting").find("js_add(") == std::string::npos);
    CHECK(functionText(readable, "callTwice").find("js_call(") == std::string::npos);
    CHECK(functionText(readable, "methodOrder").find(".method(") != std::string::npos);
    CHECK(functionText(readable, "repeatText").find("range(") != std::string::npos);
    CHECK(functionText(readable, "forFinally").find("finally:") != std::string::npos);
    CHECK(functionText(readable, "forFinally").find("range(") == std::string::npos);
    CHECK(functionText(readable, "variableBound").find("range(") == std::string::npos);
    CHECK(functionText(readable, "counterWrite").find("range(") == std::string::npos);
    CHECK(functionText(readable, "switchFall").find("_js_tmp_") != std::string::npos);
    CHECK(functionText(readable, "simpleChoice").find("match ") != std::string::npos);
    CHECK(functionText(readable, "simpleChoice").find("_js_tmp_") == std::string::npos);
    CHECK(functionText(readable, "loose").find("js_equal(") != std::string::npos);
    CHECK(functionText(readable, "coalesce").find("js_") != std::string::npos);
    CHECK(functionText(readable, "optionalMethod").find("js_") != std::string::npos);
    CHECK(functionText(readable, "lazyAnd").find(" and ") != std::string::npos);
    CHECK(functionText(readable, "lazyOr").find(" or ") != std::string::npos);
    const auto shadowRange = TranslateJavaScriptToPython("function range(x){return x} function loop(n){let s=0;for(let i=0;i<n;i++)s+=i;return s}", options);
    CHECK(shadowRange.complete);
    const auto rangeLoop = functionText(shadowRange, "loop");
    CHECK(rangeLoop.find("in range(") == std::string::npos);
    const auto unrelatedRange = TranslateJavaScriptToPython("function unrelated(range){return range} function repeat(text,count){let out='';for(let i=0;i<count;i++)out+=text;return out}", options);
    CHECK(unrelatedRange.complete);
    CHECK(functionText(unrelatedRange, "repeat").find("range(count)") != std::string::npos);
    const auto unsignedShift = TranslateJavaScriptToPython("function shift(x){x >>>= 1; return x;}", options);
    CHECK(unsignedShift.complete);
    CHECK(unsignedShift.pythonText.find(">>>") == std::string::npos);
    CHECK(unsignedShift.pythonText.find("js_") != std::string::npos);
    const auto edges = TranslateJavaScriptToPython(edgeSource, options);
    CHECK(edges.complete);
    checkMap(edges, edgeSource);
    CHECK(edges.pythonText.find("1.toString(") == std::string::npos);
    CHECK(edges.pythonText.find("replacement = 0") != std::string::npos);
    CHECK(edges.pythonText.find("self = ") != std::string::npos);
    CHECK(functionText(edges, "defaults").find("js_undefined") != std::string::npos);
    for (int which = 0; which < 6; ++which) {
        auto limited = options;
        if (which == 0) limited.maxSourceBytes = 2;
        if (which == 1) limited.maxTokens = 2;
        if (which == 2) limited.maxOutputBytes = 16;
        if (which == 3) limited.maxOutputLines = 2;
        if (which == 4) limited.maxNesting = 2;
        if (which == 5) limited.cancelled = [] { return true; };
        const auto result = TranslateJavaScriptToPython(which == 4 ? "const x=((((((((1))))))));" : source, limited);
        CHECK(!result.complete);
        if (which != 4) checkMap(result, source);
    }
    const std::string mode = argc > 1 ? argv[1] : "";
    if (mode == "--emit-source") std::printf("%s", source.c_str());
    else if (mode == "--emit-readable") std::printf("%s", readable.pythonText.c_str());
    else if (mode == "--emit-detailed") std::printf("%s", detailed.pythonText.c_str());
    else if (mode == "--emit-report") emitReport(readable);
    else if (mode == "--emit-edge-readable") std::printf("%s", edges.pythonText.c_str());
    else if (!failures) std::printf("javascript_readable_test: passed\n");
    if (failures) std::fprintf(stderr, "javascript_readable_test: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
