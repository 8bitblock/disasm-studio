#include "Core/JavaScriptBindings.h"
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::printf("FAIL line %d: %s\n", __LINE__, #value); ++failures; } } while (0)

struct Fixture {
    std::string source;
    ds::JavaScriptSyntaxTree syntax;
    ds::JavaScriptBindings bindings;
    explicit Fixture(std::string text) : source(std::move(text)), syntax(ds::ParseJavaScriptSyntax(source)),
        bindings(ds::BuildJavaScriptBindings(syntax.root(), source)) {
        CHECK(syntax.ok()); CHECK(syntax.errorCount == 0); CHECK(bindings.ok());
    }
    TSNode at(const char* marker) const {
        const std::string needle = std::string("/*") + marker + "*/";
        auto offset = source.find(needle);
        if (offset == std::string::npos) throw std::runtime_error("missing test marker");
        offset += needle.size();
        std::vector<TSNode> todo{syntax.root()};
        while (!todo.empty()) {
            auto n = todo.back(); todo.pop_back();
            if (ts_node_start_byte(n) == offset) {
                const auto t = std::string_view(ts_node_type(n));
                if (t == "identifier" || t == "undefined" || t == "shorthand_property_identifier_pattern" ||
                    t == "shorthand_property_identifier") return n;
            }
            for (uint32_t i = 0; i < ts_node_named_child_count(n); ++i) todo.push_back(ts_node_named_child(n, i));
        }
        throw std::runtime_error("marker is not followed by an identifier");
    }
    std::string name(const char* marker) const { return bindings.identifierName(at(marker)); }
};

int main() {
    {
        Fixture f("function f(){let /*outer*/value=1;{let /*inner*/value=2;use(/*inside*/value);}return /*after*/value;}");
        CHECK(f.name("outer") == f.name("after"));
        CHECK(f.name("inner") == f.name("inside"));
        CHECK(f.name("outer") != f.name("inner"));
    }
    {
        Fixture f("function f(){var /*first*/x=1;var /*again*/x;return /*read*/x;}");
        CHECK(f.name("first") == f.name("again") && f.name("again") == f.name("read"));
        CHECK(f.bindings.isFirstDeclaration(f.at("first")));
        CHECK(!f.bindings.isFirstDeclaration(f.at("again")));
        CHECK(std::strcmp(f.bindings.bindingKind(f.at("read")), "var") == 0);
    }
    {
        Fixture f("function f(/*parameter*/x){var /*again*/x;return /*read*/x;}");
        CHECK(f.name("parameter") == f.name("again") && f.name("again") == f.name("read"));
        CHECK(!f.bindings.isFirstDeclaration(f.at("again")));
    }
    {
        Fixture f("let /*outer*/error=1;try{throw 2}catch(/*caught*/error){use(/*inside*/error)}use(/*after*/error)");
        CHECK(f.name("outer") == f.name("after"));
        CHECK(f.name("caught") == f.name("inside"));
        CHECK(f.name("outer") != f.name("caught"));
    }
    {
        Fixture f("function f(/*parameter*/undefined){return /*inside*/undefined;}use(/*outside*/undefined)");
        CHECK(f.bindings.isBound(f.at("inside")));
        CHECK(!f.bindings.isBound(f.at("outside")));
        CHECK(f.name("parameter") == f.name("inside"));
    }
    {
        Fixture f("let /*outer*/value=1;function f(a=/*default*/value){var /*inner*/value=2;return /*body*/value;}");
        CHECK(f.name("outer") == f.name("default"));
        CHECK(f.name("inner") == f.name("body"));
        CHECK(f.name("outer") != f.name("inner"));
    }
    {
        Fixture f("function f(a=/*read*/later,/*later*/later=2){return later}");
        CHECK(f.name("read") == f.name("later"));
        CHECK(f.bindings.isBeforeInitialization(f.at("read")));
    }
    {
        Fixture f("function f(){return /*before*/g();function /*decl*/g(){return 1}}");
        CHECK(f.name("before") == f.name("decl"));
        CHECK(std::strcmp(f.bindings.bindingKind(f.at("before")), "function") == 0);
    }
    {
        Fixture f("const f=function /*inner*/recur(){return /*inside*/recur()};use(/*outside*/recur)");
        CHECK(f.name("inner") == f.name("inside"));
        CHECK(f.bindings.isBound(f.at("inside")));
        CHECK(!f.bindings.isBound(f.at("outside")));
    }
    {
        Fixture f("function f(){for(let /*decl*/index=0;index<2;index++){use(()=>/*read*/index)}return /*outside*/index}");
        CHECK(f.name("decl") == f.name("read"));
        CHECK(f.bindings.isPerIterationBinding(f.at("read")));
        CHECK(!f.bindings.isBound(f.at("outside")));
        CHECK(f.name("decl") != f.name("outside"));
    }
    {
        Fixture f("const {[key()]:/*decl*/value=other,...rest}=object;use(/*read*/value,/*rest*/rest)");
        CHECK(f.name("decl") == f.name("read"));
        CHECK(f.bindings.isBound(f.at("rest")));
    }
    {
        Fixture f("import {external as /*decl*/local} from 'module';use(/*read*/local)");
        CHECK(f.name("decl") == f.name("read"));
        CHECK(std::strcmp(f.bindings.bindingKind(f.at("read")), "import") == 0);
    }
    {
        Fixture f("let /*one*/$value=1,/*two*/_dollar_value=2;use(/*read*/$value)");
        CHECK(f.name("one") != f.name("two"));
        CHECK(f.name("one") == f.name("read"));
    }
    {
        Fixture f("function f(/*escaped*/\\u0061){return /*plain*/a}");
        CHECK(f.name("escaped") == f.name("plain"));
        CHECK(f.bindings.isBound(f.at("plain")));
    }
    {
        Fixture f("const holder=class /*inner*/Inside{method(){return /*read*/Inside}};use(/*outside*/Inside)");
        CHECK(f.name("inner") == f.name("read"));
        CHECK(f.bindings.isBound(f.at("read")) && !f.bindings.isBound(f.at("outside")));
    }
    {
        std::string source = "function f(){";
        source.append(2000, '{'); source += "let value=1;use(value);"; source.append(2000, '}'); source += '}';
        Fixture f(std::move(source));
        CHECK(f.bindings.ok());
        const auto cancelled = ds::BuildJavaScriptBindings(f.syntax.root(), f.source, [] { return true; });
        CHECK(cancelled.cancelled && !cancelled.ok());
    }
    std::printf("javascript_bindings_test: %s (%d failures)\n", failures ? "failed" : "passed", failures);
    return failures ? 1 : 0;
}
