#include "Core/JavaScriptSyntax.h"
#include <cstdio>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

static int failures = 0;
#define CHECK(condition) do { if (!(condition)) { std::printf("FAIL line %d: %s\n", __LINE__, #condition); ++failures; } } while (false)

int main(int argc, char** argv) {
    const std::string modern = R"JS((()=>{class Example extends Parent { #value=1; static { this.ready=true; } async *values(){ yield await call?.(this.#value); } } const obj={method(a){return `${a}:${/a+/gi.test(a)}`;},...other}; for(const key in obj){switch(key){case 'x':continue;default:obj[key]??=null;}} try{throw new Error('x')}catch(e){console.log(e)}finally{done()} })(); export {Example};)JS";
    auto tree = ds::ParseJavaScriptSyntax(modern);
    CHECK(tree.ok() && tree.errorCount == 0 && tree.nodeCount > 100);
    CHECK(ts_node_start_byte(tree.root()) == 0 && ts_node_end_byte(tree.root()) == modern.size());
    CHECK(std::string(ts_node_type(tree.root())) == "program");
    auto moved = std::move(tree);
    CHECK(moved.ok() && !tree.tree);
    auto invalid = ds::ParseJavaScriptSyntax("function broken( { return;");
    CHECK(invalid.ok() && invalid.errorCount > 0);
    CHECK(ds::ParseJavaScriptSyntax("").ok());
    const auto emptyExactBudget = ds::ParseJavaScriptSyntax("", {}, 0, 1);
    CHECK(emptyExactBudget.ok() && emptyExactBudget.nodeCount == 1 && emptyExactBudget.errorCount == 0);
    const auto zeroNodeBudget = ds::ParseJavaScriptSyntax("", {}, 0, 0);
    CHECK(!zeroNodeBudget.ok() && !zeroNodeBudget.tree && zeroNodeBudget.nodeCount == 0);
    CHECK(zeroNodeBudget.error.find("node limit") != std::string::npos);
    CHECK(!ds::ParseJavaScriptSyntax(modern, {}, 4).ok());
    const auto tinyNodeBudget = ds::ParseJavaScriptSyntax(modern, {}, modern.size(), 2);
    CHECK(!tinyNodeBudget.ok() && !tinyNodeBudget.tree && tinyNodeBudget.nodeCount == 2);
    CHECK(tinyNodeBudget.error.find("node limit") != std::string::npos);
    CHECK(ds::ParseJavaScriptSyntax(modern, [] { return true; }).cancelled);
    CHECK(!ds::ParseJavaScriptSyntax(modern, []() -> bool { throw std::runtime_error("stop"); }).ok());
    std::string large;
    for (int i = 0; i < 50000; ++i) large += "function f(){return `hello${1+2}`;}\n";
    size_t checks = 0;
    auto cancelled = ds::ParseJavaScriptSyntax(large, [&] { return ++checks > 12; });
    CHECK(cancelled.cancelled && !cancelled.tree);
    if (argc == 2) {
        std::ifstream input(argv[1], std::ios::binary);
        CHECK(bool(input));
        const std::string source((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        auto full = ds::ParseJavaScriptSyntax(source);
        CHECK(full.ok() && full.errorCount == 0);
        CHECK(ts_node_end_byte(full.root()) == source.size());
        std::printf("Native full-file parse: %zu bytes, %u nodes, %u syntax errors\n", source.size(), full.nodeCount, full.errorCount);
    }
    std::printf("JavaScript syntax tests: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
