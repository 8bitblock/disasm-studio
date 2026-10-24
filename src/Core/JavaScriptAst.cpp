#include "JavaScriptAst.h"
#include "JavaScriptSyntax.h"
#include "JavaScriptBindings.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace ds {
namespace {
using Node = TSNode;
bool nil(Node n) { return ts_node_is_null(n); }
std::string_view type(Node n) { return nil(n) ? "" : ts_node_type(n); }
Node field(Node n, const char* name) { return nil(n) ? Node{} : ts_node_child_by_field_name(n, name, static_cast<uint32_t>(std::strlen(name))); }
Node child(Node n, uint32_t i = 0) { return nil(n) ? Node{} : ts_node_named_child(n, i); }
std::vector<Node> children(Node n) {
    std::vector<Node> result;
    if (nil(n)) return result;
    for (uint32_t i = 0; i < ts_node_named_child_count(n); ++i) {
        Node c = child(n, i);
        if (type(c) != "comment") result.push_back(c);
    }
    return result;
}
bool functionNode(Node n) {
    const auto t = type(n);
    return t == "function_declaration" || t == "function_expression" || t == "arrow_function" ||
        t == "generator_function" || t == "generator_function_declaration" || t == "method_definition";
}
std::string quote(std::string_view s) {
    std::string r = "\"";
    constexpr char hex[] = "0123456789abcdef";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { r += '\\'; r += char(c); }
        else if (c == '\n') r += "\\n";
        else if (c == '\r') r += "\\r";
        else if (c == '\t') r += "\\t";
        else if (c < 32 || c == 127) { r += "\\x"; r += hex[c >> 4]; r += hex[c & 15]; }
        else r += char(c);
    }
    return r + '"';
}
// JS string spelling -> Python literal spelling, without running any source.
std::string stringValue(std::string_view raw) {
    std::string r = "\"";
    for (size_t i = 1; i + 1 < raw.size(); ++i) {
        unsigned char c = raw[i];
        if (c != '\\') {
            if (c == '\r') { if (i + 2 < raw.size() && raw[i + 1] == '\n') ++i; r += "\\n"; }
            else { const auto q = quote(std::string_view(reinterpret_cast<const char*>(&c), 1)); r += q.substr(1, q.size() - 2); }
            continue;
        }
        if (++i + 1 >= raw.size()) break;
        c = raw[i];
        if (c == '\n') continue;
        if (c == '\r') { if (i + 2 < raw.size() && raw[i + 1] == '\n') ++i; continue; }
        if (c == '\\' || c == '"') { r += '\\'; r += char(c); }
        else if (c == 'n' || c == 'r' || c == 't' || c == 'b' || c == 'f' || c == 'v') { r += '\\'; r += char(c); }
        else if (c == 'x' && i + 3 < raw.size()) { r += "\\x"; r += raw.substr(i + 1, 2); i += 2; }
        else if (c == 'u' && i + 1 < raw.size()) {
            if (raw[i + 1] == '{') {
                const size_t end = raw.find('}', i + 2);
                if (end != std::string_view::npos && end - i - 2 <= 8) {
                    const auto digits = raw.substr(i + 2, end - i - 2);
                    r += "\\U" + std::string(8 - digits.size(), '0') + std::string(digits); i = end;
                } else r += "u";
            } else if (i + 5 < raw.size()) { r += "\\u"; r += raw.substr(i + 1, 4); i += 4; }
        } else if (c >= '0' && c <= '7') {
            unsigned int value = c - '0';
            size_t count = 1;
            while (count < (c <= '3' ? 3u : 2u) && i + 2 < raw.size() && raw[i + 1] >= '0' && raw[i + 1] <= '7') {
                value = value * 8 + raw[++i] - '0'; ++count;
            }
            constexpr char hex[] = "0123456789abcdef";
            r += "\\x"; r += hex[(value >> 4) & 15]; r += hex[value & 15];
        } else r += char(c);
    }
    return r + '"';
}
struct Halt {};

class AstTranslation {
public:
    AstTranslation(std::string_view source, const JavaScriptSourceOptions& options) : source_(source), options_(options) {}
    JavaScriptSourceResult run() {
        result_.engine = "tree-sitter";
        result_.pythonStyle = options_.pythonStyle;
        if (readable()) result_.presentationNotes = {
            "Readable Python is an approximation for reading; original JavaScript and source mappings remain authoritative.",
            "Python operators, truthiness, calls and collection syntax can differ from JavaScript coercion, equality, numeric and object semantics.",
            "Optional chains, nullish selection, readonly writes and complex control flow retain explicit JavaScript operations; no runtime is bundled."
        };
        try {
            if (source_.size() > (std::min)(options_.maxSourceBytes, size_t(16 * 1024 * 1024))) {
                fail({}, "Source exceeds the configured byte limit."); throw Halt{};
            }
            lines_.push_back(0);
            for (size_t i = 0; i < source_.size(); ++i) {
                if ((i & 4095) == 0) cancel();
                if (source_[i] == '\r') { if (i + 1 < source_.size() && source_[i + 1] == '\n') ++i; lines_.push_back(static_cast<uint32_t>(i + 1)); }
                else if (source_[i] == '\n') lines_.push_back(static_cast<uint32_t>(i + 1));
                else if (i + 2 < source_.size() && static_cast<unsigned char>(source_[i]) == 0xe2 && static_cast<unsigned char>(source_[i + 1]) == 0x80 &&
                         (static_cast<unsigned char>(source_[i + 2]) == 0xa8 || static_cast<unsigned char>(source_[i + 2]) == 0xa9)) { i += 2; lines_.push_back(static_cast<uint32_t>(i + 1)); }
            }
            result_.sourceLineCount = static_cast<uint32_t>(lines_.size());
            auto syntax = ParseJavaScriptSyntax(source_, options_.cancelled, options_.maxSourceBytes, options_.maxTokens);
            if (!syntax.ok()) { fail({}, syntax.error.empty() ? "JavaScript syntax could not be parsed completely." : syntax.error); throw Halt{}; }
            Node root = syntax.root();
            inventory(root);
            bindings_ = BuildJavaScriptBindings(root, source_, options_.cancelled);
            if (!bindings_.ok()) { fail({}, bindings_.error.empty() ? "Binding analysis cancelled." : bindings_.error); throw Halt{}; }
            if (readable()) {
                readableFunctionNames();
                emit(0, "# Readable Python approximation; original JavaScript remains authoritative.", {});
                emit(0, "# Python operators and truthiness may differ; explicit js_* operations retain complex JavaScript behavior.", {});
            } else {
                emit(0, "# Python-style pseudocode; original JavaScript remains authoritative.", {});
                emit(0, "# js_* operations model JavaScript values, references, closures and completion flow; no runtime is bundled.", {});
                emit(0, "# Function bodies are indexed separately; js_function captures their original lexical environment at each creation site.", {});
            }
            for (size_t i = 0; i < functions_.size(); ++i) emitFunction(i);
            emit(0, "# Module initialization (source order)", root);
            stmt(root, 0);
        } catch (const Halt&) {
            // A bound/cancellation cannot leave an unterminated Python suite.
            const std::string stopped = "# Translation stopped: see diagnostics; no complete Python view was produced.\n";
            result_.pythonText.clear(); result_.lineSource.clear(); result_.lineSourceByte.clear(); result_.functions.clear();
            if (options_.maxOutputLines && options_.maxOutputBytes >= stopped.size()) {
                result_.pythonText = stopped; result_.lineSource = {0}; result_.lineSourceByte = {0};
            }
        }
        return std::move(result_);
    }
private:
    std::string_view source_;
    const JavaScriptSourceOptions& options_;
    JavaScriptSourceResult result_;
    JavaScriptBindings bindings_;
    std::vector<uint32_t> lines_;
    struct Function { Node node; std::string name, display; bool needsEnvironment = false; };
    std::vector<Function> functions_;
    std::unordered_map<uint32_t, size_t> functionIndex_;
    std::unordered_set<std::string> functionNames_;
    std::unordered_map<std::string, std::string> names_;
    std::unordered_set<std::string> usedNames_;
    struct Control { enum Kind { Loop, Switch, Label } kind; Node step{}, condition{}; std::string label; bool doWhile = false; };
    std::vector<Control> controls_;
    std::unordered_map<uint32_t,std::vector<std::string>> loopLabels_;
    std::unordered_set<std::string> pendingParameters_;
    std::string readableSelfBinding_, readableSelfValue_;
    size_t depth_ = 0;
    uint32_t serial_ = 0;
    bool asyncFunction_ = false, generatorFunction_ = false;
    bool readable() const { return options_.pythonStyle == JavaScriptPythonStyle::Readable; }
    uint32_t line(Node n) const {
        if (nil(n)) return 0;
        return static_cast<uint32_t>(std::upper_bound(lines_.begin(), lines_.end(), ts_node_start_byte(n)) - lines_.begin());
    }
    std::string raw(Node n) const { return nil(n) ? "" : std::string(source_.substr(ts_node_start_byte(n), ts_node_end_byte(n) - ts_node_start_byte(n))); }
    bool token(Node n, std::string_view value) const {
        if (nil(n)) return false;
        for (uint32_t i = 0; i < ts_node_child_count(n); ++i) if (type(ts_node_child(n, i)) == value) return true;
        return false;
    }
    void cancel() {
        if (options_.cancelled && options_.cancelled()) { fail({}, "Translation cancelled."); throw Halt{}; }
    }
    void fail(Node n, std::string message) {
        result_.complete = false;
        if (result_.diagnostics.size() < 128) result_.diagnostics.push_back({line(n), std::move(message)});
    }
    struct Depth {
        AstTranslation& t;
        explicit Depth(AstTranslation& self) : t(self) {
            t.cancel();
            if (++t.depth_ > (std::min)(t.options_.maxNesting, size_t(1024))) { t.fail({}, "Syntax nesting limit reached."); throw Halt{}; }
        }
        ~Depth() { --t.depth_; }
    };
    void emit(size_t indent, const std::string& text, Node n) {
        cancel();
        if (result_.lineSource.size() >= (std::min)(options_.maxOutputLines, size_t(1000000)) ||
            result_.pythonText.size() + text.size() + indent * 4 + 1 > (std::min)(options_.maxOutputBytes, size_t(64 * 1024 * 1024))) {
            fail(n, "Python output limit reached."); throw Halt{};
        }
        result_.pythonText.append(indent * 4, ' '); result_.pythonText += text; result_.pythonText += '\n';
        result_.lineSource.push_back(line(n)); result_.lineSourceByte.push_back(nil(n) ? 0 : ts_node_start_byte(n));
    }
    std::string name(std::string value) {
        if (auto it = names_.find(value); it != names_.end()) return it->second;
        std::string s;
        for (unsigned char c : value) {
            if (std::isalnum(c) && c < 128 || c == '_') s += char(c);
            else if (c == '$') s += "_dollar_";
            else { constexpr char hex[] = "0123456789abcdef"; s += "_x"; s += hex[c >> 4]; s += hex[c & 15]; }
        }
        if (s.empty() || std::isdigit(static_cast<unsigned char>(s[0]))) s = "v_" + s;
        static const std::unordered_set<std::string> reserved = {"False","None","True","and","as","assert","async","await","break","class","continue","def","del","elif","else","except","finally","for","from","global","if","import","in","is","lambda","nonlocal","not","or","pass","raise","return","try","while","with","yield","match","case"};
        if (reserved.count(s) || s.rfind("js_", 0) == 0 || s.rfind("_js_", 0) == 0) s += "_value";
        const std::string base = s;
        unsigned suffix = 2;
        while (!usedNames_.insert(s).second) s = base + "_" + std::to_string(suffix++);
        names_[value] = s; return s;
    }
    std::string temporary() { return "_js_tmp_" + std::to_string(++serial_); }
    std::string identifier(Node n) const { return bindings_.identifierName(n); }
    bool readOnly(Node n) const {
        const std::string_view kind = bindings_.bindingKind(n);
        return kind == "const" || kind == "import" || kind == "named-function" || kind == "named-class";
    }
    void readableFunctionNames() {
        std::unordered_set<std::string> occupied = {"range", "len", "str", "int", "float", "bool", "list", "dict", "set", "tuple", "object", "type", "print", "sum", "min", "max", "enumerate", "zip", "abs", "any", "all", "Exception", "BaseException"};
        const auto builtinNames = occupied;
        for (const auto& binding : bindings_.bindings()) occupied.insert(binding.pythonName);
        std::unordered_set<std::string> assigned;
        for (auto& fn : functions_) {
            cancel();
            Node own = field(fn.node,"name"), parent = ts_node_parent(fn.node);
            if (nil(own) && type(parent) == "variable_declarator") own = field(parent,"name");
            if (type(own) != "identifier" && type(own) != "undefined") own = {};
            std::string ownName = identifier(own);
            bool nested = false, scopedCreation = false;
            for (Node p = parent; !nil(p); p = ts_node_parent(p)) {
                if (functionNode(p)) { nested = true; break; }
                if (type(p) == "statement_block" || type(p) == "for_statement" || type(p) == "for_in_statement" ||
                    type(p) == "catch_clause" || type(p) == "switch_body") scopedCreation = true;
            }
            fn.needsEnvironment = nested || scopedCreation || token(fn.node,"async") || token(fn.node,"*") || type(fn.node) == "method_definition";
            if (!fn.needsEnvironment) {
                std::vector<Node> body{field(fn.node,"body")};
                while (!body.empty()) {
                    Node part = body.back(); body.pop_back(); cancel();
                    if (functionNode(part)) continue;
                    if (type(part) == "this" || type(part) == "super" || type(part) == "meta_property" ||
                        (type(part) == "identifier" && raw(part) == "arguments")) { fn.needsEnvironment = true; break; }
                    for (Node c : children(part)) body.push_back(c);
                }
            }
            std::string base = ownName.empty() ? name(fn.display) : ownName;
            if (fn.display.rfind("arrow_",0) == 0 && ownName.empty()) base = "callback";
            if (fn.display.rfind("function_",0) == 0 && ownName.empty()) base = "anonymous_function";
            const bool sourceCollision = builtinNames.count(base) || (occupied.count(base) &&
                (base != ownName || nested || (type(parent) == "variable_declarator" && ownName == identifier(field(parent,"name")))));
            if (sourceCollision) base += "_function";
            std::string generated = base;
            unsigned suffix = 2;
            while (assigned.count(generated) || (generated != ownName && occupied.count(generated))) generated = base + "_" + std::to_string(suffix++);
            assigned.insert(generated); occupied.insert(generated); fn.name = std::move(generated);
        }
    }
    void inventory(Node root) {
        struct Item { Node n; size_t depth; };
        std::vector<Item> todo{{root, 0}};
        while (!todo.empty()) {
            cancel();
            auto [n, depth] = todo.back(); todo.pop_back();
            if (++result_.syntaxNodeCount > (std::min)(options_.maxTokens, size_t(4000000))) { fail(n, "Syntax-node budget reached."); throw Halt{}; }
            if (depth > (std::min)(options_.maxNesting, size_t(1024))) { fail(n, "Syntax nesting limit reached."); throw Halt{}; }
            if (ts_node_is_error(n) || ts_node_is_missing(n)) { fail(n, "Invalid JavaScript syntax at " + std::string(type(n))); throw Halt{}; }
            if (functionNode(n)) {
                std::string display = raw(field(n, "name"));
                if (display.empty()) {
                    Node p = ts_node_parent(n);
                    if (type(p) == "variable_declarator") display = raw(field(p, "name"));
                    else if (type(p) == "pair") display = raw(field(p, "key"));
                }
                if (display.empty() || display.size() > 80) display = std::string(type(n) == "arrow_function" ? "arrow_" : "function_") + std::to_string(ts_node_start_byte(n));
                std::string generated = "_js_body_" + name(display) + "_" + std::to_string(ts_node_start_byte(n));
                if (!functionNames_.insert(generated).second) { generated += "_at_" + std::to_string(ts_node_start_byte(n)); functionNames_.insert(generated); }
                functionIndex_[ts_node_start_byte(n)] = functions_.size();
                functions_.push_back({n, generated, display});
            }
            const uint32_t count = ts_node_named_child_count(n);
            for (uint32_t i = count; i > 0; --i) todo.push_back({child(n, i - 1), depth + 1});
        }
    }
    std::string unknown(Node n) {
        ++result_.unsupportedSyntaxNodes;
        fail(n, "Unsupported syntax node: " + std::string(type(n)));
        return "js_unsupported(" + quote(type(n)) + ", " + std::to_string(ts_node_start_byte(n)) + ")";
    }
    std::string functionValue(Node n) {
        auto it = functionIndex_.find(ts_node_start_byte(n));
        if (it == functionIndex_.end()) return unknown(n);
        if (readable() && !functions_[it->second].needsEnvironment) return functions_[it->second].name;
        return "js_function(" + functions_[it->second].name + ", js_environment(), lexical_this=" +
            (type(n) == "arrow_function" ? "True" : "False") + ", async_function=" + (token(n,"async") ? "True" : "False") +
            ", generator=" + (token(n,"*") ? "True" : "False") + ")";
    }
    bool pythonProperty(std::string_view value) const {
        if (value.empty() || !(std::isalpha(static_cast<unsigned char>(value[0])) || value[0] == '_')) return false;
        for (unsigned char c : value) if (!(c < 128 && std::isalnum(c)) && c != '_') return false;
        static const std::unordered_set<std::string_view> reserved = {"False","None","True","and","as","assert","async","await","break","class","continue","def","del","elif","else","except","finally","for","from","global","if","import","in","is","lambda","nonlocal","not","or","pass","raise","return","try","while","with","yield"};
        return !reserved.count(value);
    }
    std::string condition(Node n) {
        while (type(n) == "parenthesized_expression") n = child(n);
        const auto text = expr(n);
        return readable() ? text : "js_truthy(" + text + ")";
    }
    std::string key(Node n) {
        if (type(n) == "computed_property_name") return "js_property_key(" + expr(child(n)) + ")";
        if (type(n) == "string" || type(n) == "number") return expr(n);
        if (type(n) == "private_property_identifier") return "js_private_key(" + quote(raw(n)) + ")";
        return quote(raw(n));
    }
    std::string reference(Node n) {
        const auto t = type(n);
        if (t == "parenthesized_expression") return reference(child(n));
        if (t == "identifier" || t == "undefined" || t == "shorthand_property_identifier_pattern") return std::string(readOnly(n) ? "js_const_ref(" : "js_ref(") + quote(identifier(n)) + ")";
        if (t == "member_expression") return "js_property_ref(" + expr(field(n, "object")) + ", " + key(field(n, "property")) + ")";
        if (t == "subscript_expression") return "js_property_ref(" + expr(field(n, "object")) + ", " + expr(field(n, "index")) + ")";
        return unknown(n);
    }
    std::string list(const std::vector<std::string>& values) {
        std::string r = "[";
        for (const auto& value : values) { if (r.size() > 1) r += ", "; r += value; }
        return r + "]";
    }
    std::string pattern(Node n, bool initialize = true) {
        Depth guard(*this);
        const auto t = type(n);
        if (t == "identifier" || t == "shorthand_property_identifier_pattern" || t == "undefined") return initialize ? "js_bind(" + quote(identifier(n)) + ")" : "js_target(lambda: " + reference(n) + ")";
        if (t == "member_expression" || t == "subscript_expression") return "js_target(lambda: " + reference(n) + ")";
        if (t == "assignment_pattern" || t == "object_assignment_pattern") return "js_default(" + pattern(field(n, "left"), initialize) + ", lambda: " + expr(field(n, "right")) + ")";
        if (t == "rest_pattern") return "js_rest_pattern(" + pattern(child(n), initialize) + ")";
        if (t == "array_pattern" || t == "object_pattern") {
            std::vector<std::string> parts;
            bool value = false;
            for (uint32_t i = 0; i < ts_node_child_count(n); ++i) {
                Node c = ts_node_child(n, i);
                if (type(c) == ",") { if (!value && t == "array_pattern") parts.push_back("js_hole"); value = false; }
                else if (ts_node_is_named(c) && type(c) != "comment") {
                    if (type(c) == "pair_pattern") parts.push_back("(lambda: " + key(field(c, "key")) + ", " + pattern(field(c, "value"), initialize) + ")");
                    else if (t == "object_pattern" && type(c) != "rest_pattern") {
                        Node k = type(c) == "object_assignment_pattern" ? field(c, "left") : c;
                        parts.push_back("(lambda: " + quote(raw(k)) + ", " + pattern(c, initialize) + ")");
                    } else parts.push_back(pattern(c, initialize));
                    value = true;
                }
            }
            return std::string(t == "array_pattern" ? "js_array_pattern(" : "js_object_pattern(") + list(parts) + ")";
        }
        return unknown(n);
    }
    std::string arguments(Node n) {
        std::vector<std::string> parts;
        for (Node c : children(n)) {
            if (type(c) == "spread_element") parts.push_back("js_spread(" + expr(child(c)) + ")");
            else parts.push_back(expr(c));
        }
        return list(parts);
    }
    bool optionalChain(Node n) const {
        while (!nil(n)) {
            const auto t = type(n);
            if (t != "member_expression" && t != "subscript_expression" && t != "call_expression") return false;
            if (!nil(field(n,"optional_chain"))) return true;
            n = field(n,t == "call_expression" ? "function" : "object");
        }
        return false;
    }
    std::string chain(Node n, bool deleting = false) {
        std::vector<Node> steps; Node base = n;
        while (type(base) == "member_expression" || type(base) == "subscript_expression" || type(base) == "call_expression") {
            steps.push_back(base); base = field(base,type(base) == "call_expression" ? "function" : "object");
        }
        std::vector<std::string> operations;
        for (auto it = steps.rbegin(); it != steps.rend(); ++it) {
            Node step = *it;
            const auto optional = nil(field(step,"optional_chain")) ? "False" : "True";
            if (type(step) == "call_expression") operations.push_back("js_chain_call(lambda: " + arguments(field(step,"arguments")) + ", optional=" + optional + ")");
            else operations.push_back("js_chain_get(lambda: " + (type(step) == "member_expression" ? key(field(step,"property")) : expr(field(step,"index"))) + ", optional=" + optional + ")");
        }
        return "js_chain(lambda: " + expr(base) + ", " + list(operations) + ", delete_last=" + (deleting ? "True" : "False") + ")";
    }
    std::string templateValue(Node n, bool tagged = false) {
        std::vector<std::string> cooked, rawParts, values;
        size_t begin = ts_node_start_byte(n) + 1;
        for (Node c : children(n)) if (type(c) == "template_substitution") {
            const auto part = source_.substr(begin, ts_node_start_byte(c) - begin);
            rawParts.push_back(quote(part)); cooked.push_back(stringValue("`" + std::string(part) + "`"));
            values.push_back("lambda: " + expr(child(c))); begin = ts_node_end_byte(c);
        }
        const auto part = source_.substr(begin, ts_node_end_byte(n) - 1 - begin);
        rawParts.push_back(quote(part)); cooked.push_back(stringValue("`" + std::string(part) + "`"));
        if (values.empty() && !tagged) return cooked.front();
        if (tagged) return "js_template_site(" + std::to_string(ts_node_start_byte(n)) + ", " + list(cooked) + ", " + list(rawParts) + "), " + list(values);
        return "js_template(" + list(cooked) + ", " + list(values) + ")";
    }
    std::string expr(Node n) {
        Depth guard(*this);
        if (nil(n)) return "js_undefined";
        const auto t = type(n);
        if (functionNode(n)) return functionValue(n);
        if (t == "identifier" || t == "shorthand_property_identifier" || t == "undefined") {
            if (pendingParameters_.count(identifier(n))) return "js_tdz(" + quote(identifier(n)) + ")";
            if (readable() && identifier(n) == readableSelfBinding_ && std::string_view(bindings_.bindingKind(n)) == "named-function") return readableSelfValue_;
            if (t == "undefined" && !bindings_.isBound(n)) return "js_undefined";
            return identifier(n);
        }
        if (t == "private_property_identifier") return "js_private_key(" + quote(raw(n)) + ")";
        if (t == "this") return "js_this";
        if (t == "super") return "js_super";
        if (t == "true") return "True";
        if (t == "false") return "False";
        if (t == "null") return "None";
        if (t == "string") return stringValue(raw(n));
        if (t == "number") {
            auto s = raw(n); s.erase(std::remove(s.begin(), s.end(), '_'), s.end());
            if (!s.empty() && s.back() == 'n') return "js_bigint(" + quote(s.substr(0, s.size() - 1)) + ")";
            uint64_t integer = 0; bool exact = !s.empty() && (s[0] != '0' || s.size() == 1);
            for (char c : s) { if (c < '0' || c > '9' || integer > (9007199254740991ull - uint64_t(c - '0')) / 10) { exact = false; break; } integer = integer * 10 + uint64_t(c - '0'); }
            return exact ? s : "js_number(" + quote(s) + ")";
        }
        if (t == "parenthesized_expression") return "(" + expr(child(n)) + ")";
        if (t == "template_string") return templateValue(n);
        if (t == "regex") return "js_regexp(" + quote(raw(field(n, "pattern"))) + ", " + quote(raw(field(n, "flags"))) + ")";
        if (t == "meta_property") return "js_meta(" + quote(raw(n)) + ")";
        if (t == "import") return "js_import";
        if (t == "array") {
            std::vector<std::string> parts; bool value = false;
            for (uint32_t i = 0; i < ts_node_child_count(n); ++i) {
                Node c = ts_node_child(n, i);
                if (type(c) == ",") { if (!value) parts.push_back("js_hole"); value = false; }
                else if (ts_node_is_named(c) && type(c) != "comment") { parts.push_back(type(c) == "spread_element" ? (readable() ? "*" + expr(child(c)) : "js_spread(" + expr(child(c)) + ")") : expr(c)); value = true; }
            }
            if (readable()) return list(parts);
            return "js_array(" + list(parts) + ")";
        }
        if (t == "object") {
            if (readable()) {
                bool plain = true;
                for (Node c : children(n)) {
                    const auto ct = type(c); Node k = field(c,"key");
                    if (ct != "pair" && ct != "shorthand_property_identifier") plain = false;
                    if (ct == "pair" && (type(k) == "number" || raw(k) == "__proto__" || raw(k) == "\"__proto__\"" || raw(k) == "'__proto__'")) plain = false;
                }
                if (plain) {
                    std::string object = "{";
                    for (Node c : children(n)) {
                        if (object.size() > 1) object += ", ";
                        object += type(c) == "shorthand_property_identifier" ? quote(raw(c)) + ": " + expr(c) : key(field(c,"key")) + ": " + expr(field(c,"value"));
                    }
                    return object + "}";
                }
            }
            std::vector<std::string> parts;
            for (Node c : children(n)) {
                const auto ct = type(c);
                if (ct == "pair") parts.push_back("js_property(" + key(field(c, "key")) + ", " + expr(field(c, "value")) + ", prototype_setter=" + (type(field(c,"key")) == "computed_property_name" ? "False" : "True") + ")");
                else if (ct == "shorthand_property_identifier") parts.push_back("js_property(" + quote(raw(c)) + ", " + expr(c) + ")");
                else if (ct == "spread_element") parts.push_back("js_spread_properties(" + expr(child(c)) + ")");
                else if (ct == "method_definition") parts.push_back("js_method(" + key(field(c, "name")) + ", " + functionValue(c) + ", " + quote(token(c,"get") ? "get" : token(c,"set") ? "set" : "method") + ")");
                else parts.push_back(unknown(c));
            }
            return "js_object(" + list(parts) + ")";
        }
        if (t == "member_expression" || t == "subscript_expression") {
            if (optionalChain(n)) return chain(n);
            Node object = field(n, "object");
            if (readable() && type(field(n,"property")) != "private_property_identifier") {
                if (t == "subscript_expression") return expr(object) + "[" + expr(field(n,"index")) + "]";
                const auto property = raw(field(n,"property"));
                const auto receiver = type(object) == "number" ? "(" + expr(object) + ")" : expr(object);
                return receiver + (pythonProperty(property) ? "." + property : "[" + quote(property) + "]");
            }
            const std::string k = t == "member_expression" ? key(field(n, "property")) : expr(field(n, "index"));
            if (!nil(field(n, "optional_chain"))) return "js_optional_get(" + expr(object) + ", lambda: " + k + ")";
            return "js_get(" + expr(object) + ", " + k + ")";
        }
        if (t == "call_expression" || t == "new_expression") {
            if (t == "call_expression" && optionalChain(n)) return chain(n);
            Node fn = field(n, t == "new_expression" ? "constructor" : "function");
            Node args = field(n, "arguments");
            if (type(args) == "template_string") return "js_tagged_template(" + referenceOrValue(fn) + ", " + templateValue(args, true) + ")";
            if (readable() && t == "call_expression") {
                std::string parameters;
                for (Node c : children(args)) {
                    if (!parameters.empty()) parameters += ", ";
                    parameters += type(c) == "spread_element" ? "*" + expr(child(c)) : expr(c);
                }
                return expr(fn) + "(" + parameters + ")";
            }
            const bool member = type(fn) == "member_expression" || type(fn) == "subscript_expression";
            const bool optional = !nil(field(n, "optional_chain")) || (member && !nil(field(fn, "optional_chain")));
            if (t == "new_expression") return "js_new(" + expr(fn) + ", lambda: " + arguments(args) + ")";
            if (member) {
                const auto k = type(fn) == "member_expression" ? key(field(fn, "property")) : expr(field(fn, "index"));
                return std::string(optional ? "js_optional_call_method(" : "js_call_method(") + expr(field(fn, "object")) + ", " +
                    (optional ? "lambda: " : "") + k + ", lambda: " + arguments(args) +
                    (optional ? std::string(", optional_object=") + (!nil(field(fn,"optional_chain")) ? "True" : "False") + ", optional_call=" + (!nil(field(n,"optional_chain")) ? "True" : "False") : "") + ")";
            }
            return std::string(optional ? "js_optional_call(" : "js_call(") + expr(fn) + ", lambda: " + arguments(args) + ")";
        }
        if (t == "binary_expression") {
            const auto op = raw(field(n, "operator"));
            const auto left = expr(field(n, "left")), right = expr(field(n, "right"));
            if (readable()) {
                static const std::unordered_set<std::string> direct = {"+","-","*","/","%","**","<",">","<=",">=","&","|","^","<<",">>"};
                if (direct.count(op)) return "(" + left + " " + op + " " + right + ")";
                if (op == "===" || op == "!==") return "(" + left + (op == "===" ? " == " : " != ") + right + ")";
                if (op == "&&" || op == "||") return "(" + left + (op == "&&" ? " and " : " or ") + right + ")";
            }
            if (op == "&&" || op == "||" || op == "??") return std::string(op == "&&" ? "js_and(" : op == "||" ? "js_or(" : "js_nullish(") + "lambda: " + left + ", lambda: " + right + ")";
            static const std::unordered_map<std::string, std::string> names = {{"+","add"},{"-","sub"},{"*","mul"},{"/","div"},{"%","remainder"},{"**","pow"},{"==","equal"},{"!=","not_equal"},{"===","strict_equal"},{"!==","strict_not_equal"},{"<","less"},{">","greater"},{"<=","less_equal"},{">=","greater_equal"},{"&","bit_and"},{"|","bit_or"},{"^","bit_xor"},{"<<","shift_left"},{">>","shift_right"},{">>>","unsigned_shift_right"},{"in","has_property"},{"instanceof","instanceof"}};
            if (auto it = names.find(op); it != names.end()) return "js_" + it->second + "(" + left + ", " + right + ")";
            return unknown(n);
        }
        if (t == "unary_expression") {
            const auto op = raw(field(n, "operator")); Node a = field(n, "argument");
            if (op == "typeof" && (type(a) == "identifier" || type(a) == "undefined")) return "js_typeof_name(" + quote(identifier(a)) + ")";
            if (op == "delete") return optionalChain(a) ? chain(a,true) : "js_delete(" + referenceOrValue(a) + ")";
            if (op == "void") return "js_void(" + expr(a) + ")";
            if (op == "!") return readable() ? "(not " + expr(a) + ")" : "(not js_truthy(" + expr(a) + "))";
            if (op == "typeof") return "js_typeof(" + expr(a) + ")";
            if (op == "~") return readable() ? "(~" + expr(a) + ")" : "js_bit_not(" + expr(a) + ")";
            if (op == "+") return "js_number(" + expr(a) + ")";
            if (op == "-") return readable() ? "(-" + expr(a) + ")" : "js_negate(" + expr(a) + ")";
            return unknown(n);
        }
        if (t == "update_expression") {
            Node a = field(n, "argument"); const auto op = raw(field(n, "operator"));
            const bool prefix = ts_node_start_byte(field(n, "operator")) < ts_node_start_byte(a);
            return "js_update_ref(" + reference(a) + ", " + quote(op) + ", prefix=" + (prefix ? "True" : "False") + ")";
        }
        if (t == "assignment_expression" || t == "augmented_assignment_expression") {
            Node left = field(n, "left"), right = field(n, "right");
            std::string op = raw(field(n, "operator")); if (op.empty()) op = "=";
            if (type(left) == "array_pattern" || type(left) == "object_pattern") return "js_destructure(lambda: " + pattern(left, false) + ", " + expr(right) + ")";
            return "js_assign(" + reference(left) + ", " + quote(op) + ", lambda: " + expr(right) + ")";
        }
        if (t == "sequence_expression") {
            std::vector<std::string> parts;
            for (Node c : children(n)) parts.push_back("lambda: " + expr(c));
            return "js_sequence(" + list(parts) + ")";
        }
        if (t == "ternary_expression") return "(" + expr(field(n, "consequence")) + " if " + (readable() ? condition(field(n,"condition")) : "js_truthy(" + expr(field(n,"condition")) + ")") + " else " + expr(field(n, "alternative")) + ")";
        if (t == "await_expression") return "js_await(" + expr(child(n)) + ")";
        if (t == "yield_expression") return std::string(token(n,"*") ? "(yield from js_yield_iterable(" : "(yield ") + expr(child(n)) + (token(n,"*") ? "))" : ")");
        if (t == "class" || t == "class_declaration") return classValue(n);
        if (t == "spread_element") return "js_spread(" + expr(child(n)) + ")";
        return unknown(n);
    }
    std::string referenceOrValue(Node n) {
        const auto t = type(n);
        return t == "identifier" || t == "undefined" || t == "member_expression" || t == "subscript_expression" ? reference(n) : "js_value_ref(" + expr(n) + ")";
    }
    std::string classValue(Node n) {
        std::string base = "js_no_base";
        for (Node c : children(n)) if (type(c) == "class_heritage") base = expr(child(c));
        std::vector<std::string> members;
        for (Node c : children(field(n,"body"))) {
            const std::string isStatic = token(c,"static") ? "True" : "False";
            if (type(c) == "method_definition") members.push_back("js_class_method(" + key(field(c,"name")) + ", " + functionValue(c) + ", kind=" + quote(token(c,"get") ? "get" : token(c,"set") ? "set" : "method") + ", static=" + isStatic + ")");
            else if (type(c) == "field_definition") members.push_back("js_class_field(" + key(field(c,"property")) + ", lambda: " + expr(field(c,"value")) + ", static=" + isStatic + ")");
            else members.push_back(unknown(c));
        }
        return "js_class(" + quote(raw(field(n,"name"))) + ", " + base + ", " + list(members) + ")";
    }
    void bind(Node target, const std::string& value, size_t indent, Node origin) {
        if (type(target) == "identifier" || type(target) == "undefined" || type(target) == "shorthand_property_identifier_pattern") emit(indent, identifier(target) + " = " + value, origin);
        else emit(indent, "js_destructure(lambda: " + pattern(target) + ", " + value + ")", origin);
    }
    void exprStatement(Node n, size_t indent) {
        if (nil(n) || type(n) == "empty_statement") return;
        if (type(n) == "sequence_expression") { for (Node c : children(n)) exprStatement(c,indent); return; }
        if (type(n) == "assignment_expression" && type(field(n,"left")) == "identifier" && !readOnly(field(n,"left"))) { bind(field(n,"left"), expr(field(n,"right")), indent, n); return; }
        if (type(n) == "augmented_assignment_expression" && type(field(n,"left")) == "identifier" && !readOnly(field(n,"left"))) {
            static const std::unordered_map<std::string,std::string> arithmetic = {{"+=","add"},{"-=","sub"},{"*=","mul"},{"/=","div"},{"%=","remainder"},{"**=","pow"},{"&=","bit_and"},{"|=","bit_or"},{"^=","bit_xor"},{"<<=","shift_left"},{">>=","shift_right"},{">>>=","unsigned_shift_right"}};
            const auto op = raw(field(n,"operator"));
            if (auto it = arithmetic.find(op); it != arithmetic.end()) {
                const auto id = identifier(field(n,"left"));
                if (readable() && op != ">>>=") { emit(indent,id + " " + op + " " + expr(field(n,"right")),n); return; }
                emit(indent,id + " = js_" + it->second + "(" + id + ", " + expr(field(n,"right")) + ")",n); return;
            }
        }
        if (type(n) == "update_expression" && type(field(n,"argument")) == "identifier" && !readOnly(field(n,"argument"))) {
            const auto id = identifier(field(n,"argument"));
            if (readable()) { emit(indent, id + (raw(field(n,"operator")) == "++" ? " += 1" : " -= 1"), n); return; }
            emit(indent, id + " = " + (raw(field(n,"operator")) == "++" ? "js_increment(" : "js_decrement(") + id + ")", n); return;
        }
        emit(indent, expr(n), n);
    }
    void suite(Node n, size_t indent) {
        const size_t before = result_.lineSource.size(); stmt(n,indent);
        if (before == result_.lineSource.size()) emit(indent,"pass",n);
    }
    void declaration(Node n, size_t indent) {
        for (Node c : children(n)) if (type(c) == "variable_declarator") {
            Node target = field(c,"name"), value = field(c,"value");
            if (nil(value) && type(n) == "variable_declaration" && !bindings_.isFirstDeclaration(target)) continue;
            bind(target, expr(value), indent,c);
        }
    }
    void loopBody(Node loop, size_t indent) {
        auto it = loopLabels_.find(ts_node_start_byte(loop));
        if (it == loopLabels_.end()) { suite(field(loop,"body"),indent); return; }
        const auto labels = it->second; const std::string error = temporary();
        std::vector<std::string> quotedLabels;
        for (const auto& label : labels) quotedLabels.push_back(quote(label));
        emit(indent,"try:",loop); suite(field(loop,"body"),indent + 1);
        emit(indent,"except js_label_continue as " + error + ":",loop);
        emit(indent + 1,"if js_label_name(" + error + ") not in " + list(quotedLabels) + ":",loop);
        emit(indent + 2,"raise",loop);
        // Reaching the end of this iteration naturally executes the for step,
        // do-while condition and every intervening finally in JavaScript order.
    }
    void emitFunction(size_t index) {
        const auto& fn = functions_[index]; Node n = fn.node;
        controls_.clear();
        pendingParameters_.clear();
        readableSelfBinding_.clear(); readableSelfValue_.clear();
        if (readable() && !fn.needsEnvironment && type(n) == "function_expression" && !nil(field(n,"name"))) {
            readableSelfBinding_ = identifier(field(n,"name")); readableSelfValue_ = fn.name;
        }
        asyncFunction_ = token(n,"async"); generatorFunction_ = token(n,"*");
        std::vector<Node> params = children(field(n,"parameters"));
        if (!nil(field(n,"parameter"))) params.push_back(field(n,"parameter"));
        std::vector<std::string> parameterNames;
        std::unordered_set<std::string> taken;
        for (size_t i = 0; i < params.size(); ++i) {
            Node p = params[i]; if (type(p) == "assignment_pattern") p = field(p,"left");
            if (type(p) == "rest_pattern") p = child(p);
            const bool ordinary = type(p) == "identifier" || (readable() && type(p) == "undefined");
            if (ordinary) pendingParameters_.insert(identifier(p));
            std::string id = ordinary ? identifier(p) : "_js_arg_" + std::to_string(i);
            if (!taken.insert(id).second) id += "_argument_" + std::to_string(i);
            parameterNames.push_back(id);
        }
        std::string signature;
        bool defaultSeen = false;
        for (size_t i = 0; i < params.size(); ++i) {
            if (i) signature += ", ";
            defaultSeen = defaultSeen || type(params[i]) == "assignment_pattern";
            signature += (type(params[i]) == "rest_pattern" ? "*" : "") + parameterNames[i] +
                (type(params[i]) == "rest_pattern" || (readable() && !defaultSeen) ? "" : "=js_undefined");
        }
        const uint32_t first = static_cast<uint32_t>(result_.lineSource.size() + 1);
        emit(0, "def " + fn.name + "(" + signature + "):", n);
        const size_t outputIndex = result_.functions.size();
        result_.functions.push_back({fn.display, line(n), lineAt(ts_node_end_byte(n)), ts_node_start_byte(n), ts_node_end_byte(n), first, 0});
        if (asyncFunction_) emit(1,"# Async function: js_await preserves JavaScript promise suspension.",n);
        for (size_t i = 0; i < params.size(); ++i) {
            Node p = params[i];
            if (type(p) == "assignment_pattern") {
                emit(1,"if js_is_undefined(" + parameterNames[i] + "):",p);
                emit(2,parameterNames[i] + " = " + expr(field(p,"right")),p); p = field(p,"left");
            }
            if (type(p) == "rest_pattern") { emit(1,parameterNames[i] + " = js_rest_arguments(" + parameterNames[i] + ")",p); p = child(p); }
            if (type(p) != "identifier" && !(readable() && type(p) == "undefined")) bind(p,parameterNames[i],1,p);
            else if (identifier(p) != parameterNames[i]) bind(p,parameterNames[i],1,p);
            if (type(p) == "identifier" || (readable() && type(p) == "undefined")) pendingParameters_.erase(identifier(p));
        }
        pendingParameters_.clear();
        Node body = field(n,"body");
        if (type(body) == "statement_block") { suite(body,1); if (!readable()) emit(1,"return js_undefined",body); }
        else emit(1,"return " + expr(body),body);
        result_.functions[outputIndex].pythonEndLine = static_cast<uint32_t>(result_.lineSource.size());
        emit(0,"",{});
    }
    uint32_t lineAt(uint32_t byte) const { return static_cast<uint32_t>(std::upper_bound(lines_.begin(),lines_.end(),byte) - lines_.begin()); }
    Node unwrapped(Node n) const { while (type(n) == "parenthesized_expression") n = child(n); return n; }
    bool integerLiteral(Node n, int64_t& value) const {
        n = unwrapped(n);
        bool negative = false;
        if (type(n) == "unary_expression" && raw(field(n,"operator")) == "-") { negative = true; n = field(n,"argument"); }
        if (type(n) != "number") return false;
        const auto text = raw(n);
        if (text.empty() || text.size() > 9 || (text.size() > 1 && text[0] == '0')) return false;
        value = 0;
        for (char c : text) { if (c < '0' || c > '9') return false; value = value * 10 + c - '0'; }
        if (negative) value = -value;
        return true;
    }
    bool simpleLoopBody(Node body, const std::string& counter = {}, const std::string& bound = {}) {
        std::vector<Node> todo{body};
        while (!todo.empty()) {
            cancel(); Node part = todo.back(); todo.pop_back(); const auto t = type(part);
            if (functionNode(part) || t == "try_statement" || t == "continue_statement" || t == "labeled_statement" || t == "with_statement") return false;
            if (t == "call_expression" && (!bound.empty() || raw(field(part,"function")) == "eval")) return false;
            Node target{};
            if (t == "assignment_expression" || t == "augmented_assignment_expression") target = field(part,"left");
            else if (t == "update_expression") target = field(part,"argument");
            else if (t == "variable_declarator") target = field(part,"name");
            if (!nil(target) && (!counter.empty() || !bound.empty())) {
                std::vector<Node> names{target};
                while (!names.empty()) {
                    Node nameNode = names.back(); names.pop_back();
                    if (type(nameNode) == "identifier" || type(nameNode) == "undefined" || type(nameNode) == "shorthand_property_identifier_pattern") {
                        const auto id = identifier(nameNode);
                        if ((!counter.empty() && id == counter) || (!bound.empty() && id == bound)) return false;
                    }
                    for (Node c : children(nameNode)) names.push_back(c);
                }
            }
            for (Node c : children(part)) todo.push_back(c);
        }
        return true;
    }
    bool readableRange(Node n, size_t indent) {
        if (!readable() || type(n) != "for_statement" || loopLabels_.count(ts_node_start_byte(n))) return false;
        std::unordered_set<uint32_t> visibleScopes;
        for (Node ancestor = n; !nil(ancestor); ancestor = ts_node_parent(ancestor)) {
            visibleScopes.insert(bindings_.scopeId(ancestor));
            if (functionNode(ancestor) && !nil(field(ancestor,"name"))) visibleScopes.insert(bindings_.scopeId(field(ancestor,"name")));
        }
        for (const auto& binding : bindings_.bindings())
            if (binding.kind != "unbound" && binding.pythonName == "range" && visibleScopes.count(binding.scope)) return false;
        Node init = field(n,"initializer");
        if (type(init) != "lexical_declaration" || raw(field(init,"kind")) != "let") return false;
        const auto declarations = children(init);
        if (declarations.size() != 1 || type(declarations[0]) != "variable_declarator") return false;
        Node variable = field(declarations[0],"name");
        if (type(variable) != "identifier") return false;
        int64_t begin = 0;
        if (!integerLiteral(field(declarations[0],"value"),begin)) return false;
        const auto id = identifier(variable);
        Node test = unwrapped(field(n,"condition")), step = field(n,"increment");
        if (type(test) != "binary_expression" || type(field(test,"left")) != "identifier" || identifier(field(test,"left")) != id) return false;
        const auto op = raw(field(test,"operator"));
        int direction = 0;
        if (type(step) == "update_expression" && identifier(field(step,"argument")) == id) direction = raw(field(step,"operator")) == "++" ? 1 : -1;
        if (type(step) == "augmented_assignment_expression" && identifier(field(step,"left")) == id) {
            int64_t amount = 0;
            if (integerLiteral(field(step,"right"),amount) && amount == 1) {
                if (raw(field(step,"operator")) == "+=") direction = 1;
                else if (raw(field(step,"operator")) == "-=") direction = -1;
            }
        }
        if (!direction || (direction > 0 ? op != "<" && op != "<=" : op != ">" && op != ">=")) return false;
        Node boundNode = unwrapped(field(test,"right"));
        int64_t literalBound = 0;
        std::string boundName;
        if (!integerLiteral(boundNode,literalBound)) {
            if (type(boundNode) != "identifier" || std::string_view(bindings_.bindingKind(boundNode)) != "parameter") return false;
            boundName = identifier(boundNode);
        }
        if (!simpleLoopBody(field(n,"body"),id,boundName)) return false;
        std::string end = expr(boundNode);
        if (op == "<=") end = "(" + end + " + 1)";
        if (op == ">=") end = "(" + end + " - 1)";
        std::string values = direction > 0 && begin == 0 ? end : std::to_string(begin) + ", " + end;
        if (direction < 0) values += ", -1";
        emit(indent,"for " + id + " in range(" + values + "):",n);
        controls_.push_back({Control::Loop}); loopBody(n,indent + 1); controls_.pop_back();
        return true;
    }
    bool readableLoop(Node n, size_t indent) {
        if (!readable() || loopLabels_.count(ts_node_start_byte(n)) || !simpleLoopBody(field(n,"body"))) return false;
        if (readableRange(n,indent)) return true;
        const auto t = type(n);
        Node test = field(n,"condition"), step = field(n,"increment");
        if (type(test) == "empty_statement") test = {};
        if (type(step) == "empty_statement") step = {};
        if (t == "for_statement") {
            Node init = field(n,"initializer");
            if (type(init) == "lexical_declaration" || type(init) == "variable_declaration") declaration(init,indent); else exprStatement(init,indent);
        }
        emit(indent,"while " + std::string(t == "do_statement" || nil(test) ? "True" : condition(test)) + ":",n);
        controls_.push_back({Control::Loop}); loopBody(n,indent + 1); controls_.pop_back();
        if (t == "do_statement") {
            emit(indent + 1,"if not (" + condition(test) + "):",test); emit(indent + 2,"break",test);
        } else if (!nil(step)) exprStatement(step,indent + 1);
        return true;
    }
    bool readableSwitch(Node n, size_t indent) {
        if (!readable()) return false;
        const auto cases = children(field(n,"body"));
        if (cases.empty()) return false;
        for (Node c : cases) {
            Node test = field(c,"value"); int64_t number = 0;
            if (!nil(test) && type(test) != "string" && type(test) != "true" && type(test) != "false" && type(test) != "null" && !integerLiteral(test,number)) return false;
            auto body = children(c);
            if (!nil(test) && !body.empty() && ts_node_eq(body.front(),test)) body.erase(body.begin());
            if (body.empty()) return false;
            const auto last = type(body.back());
            if (last != "return_statement" && last != "throw_statement" && last != "break_statement") return false;
            if (last == "break_statement" && !nil(field(body.back(),"label"))) return false;
            std::vector<Node> todo = body;
            while (!todo.empty()) {
                cancel(); Node part = todo.back(); todo.pop_back();
                if (functionNode(part)) continue;
                if (type(part) == "break_statement" && !ts_node_eq(part,body.back())) return false;
                for (Node nested : children(part)) todo.push_back(nested);
            }
        }
        emit(indent,"match " + expr(unwrapped(field(n,"value"))) + ":",n);
        auto emitCase = [&](Node c) {
            Node test = field(c,"value");
            emit(indent + 1,"case " + (nil(test) ? std::string("_") : expr(test)) + ":",c);
            auto body = children(c);
            if (!nil(test) && !body.empty() && ts_node_eq(body.front(),test)) body.erase(body.begin());
            if (!body.empty() && type(body.back()) == "break_statement") body.pop_back();
            const size_t before = result_.lineSource.size();
            for (Node statement : body) stmt(statement,indent + 2);
            if (before == result_.lineSource.size()) emit(indent + 2,"pass",c);
        };
        for (Node c : cases) if (type(c) != "switch_default") emitCase(c);
        for (Node c : cases) if (type(c) == "switch_default") emitCase(c);
        return true;
    }
    void stmt(Node n, size_t indent) {
        Depth guard(*this);
        if (nil(n)) return;
        const auto t = type(n);
        if (t == "program" || t == "statement_block" || t == "else_clause" || t == "finally_clause") { for (Node c : children(n)) stmt(c,indent); return; }
        if (t == "comment" || t == "hash_bang_line" || t == "empty_statement") return;
        if (t == "expression_statement") { exprStatement(child(n),indent); return; }
        if (t == "lexical_declaration" || t == "variable_declaration") { declaration(n,indent); return; }
        if (t == "function_declaration" || t == "generator_function_declaration") {
            const auto value = functionValue(n);
            if (!readable() || value != identifier(field(n,"name"))) bind(field(n,"name"),value,indent,n);
            return;
        }
        if (t == "class_declaration") { bind(field(n,"name"),classValue(n),indent,n); return; }
        if (t == "return_statement") { emit(indent, readable() && nil(child(n)) ? "return" : "return " + expr(child(n)),n); return; }
        if (t == "throw_statement") { emit(indent,"raise js_throw(" + expr(child(n)) + ")",n); return; }
        if (t == "debugger_statement") { emit(indent,"js_debugger()",n); return; }
        if (t == "if_statement") {
            emit(indent,"if " + (readable() ? condition(field(n,"condition")) : "js_truthy(" + expr(field(n,"condition")) + ")") + ":",n); suite(field(n,"consequence"),indent + 1);
            if (!nil(field(n,"alternative"))) { emit(indent,"else:",field(n,"alternative")); suite(field(n,"alternative"),indent + 1); }
            return;
        }
        if (t == "while_statement" || t == "do_statement" || t == "for_statement") {
            if (readableLoop(n,indent)) return;
            Node condition = field(n,"condition"), step = field(n,"increment");
            if (type(condition) == "empty_statement") condition = {};
            if (type(step) == "empty_statement") step = {};
            if (t == "for_statement") {
                Node init = field(n,"initializer");
                if (type(init) == "lexical_declaration" || type(init) == "variable_declaration") declaration(init,indent); else exprStatement(init,indent);
            }
            const bool doWhile = t == "do_statement";
            if (doWhile || !nil(step)) {
                const auto first = temporary();
                emit(indent,first + " = True",n); emit(indent,"while True:",n);
                emit(indent + 1,"if not " + first + ":",n);
                if (doWhile) { emit(indent + 2,"if not js_truthy(" + expr(condition) + "):",condition); emit(indent + 3,"break",condition); }
                else exprStatement(step,indent + 2);
                emit(indent + 1,first + " = False",n);
                if (!doWhile && !nil(condition)) { emit(indent + 1,"if not js_truthy(" + expr(condition) + "):",condition); emit(indent + 2,"break",condition); }
            } else emit(indent,"while " + std::string(nil(condition) ? "True" : "js_truthy(" + expr(condition) + ")") + ":",n);
            controls_.push_back({Control::Loop}); loopBody(n,indent + 1); controls_.pop_back();
            return;
        }
        if (t == "for_in_statement") {
            Node left = field(n,"left"); const bool simple = type(left) == "identifier";
            const bool declares = token(n,"var") || token(n,"let") || token(n,"const");
            const bool checkedAssignment = !declares && simple && readOnly(left);
            const auto item = simple && !checkedAssignment ? identifier(left) : temporary();
            const auto helper = raw(field(n,"operator")) == "in" ? "js_enumerable_keys" : token(n,"await") ? "js_async_iterable" : "js_iterable";
            emit(indent,"for " + item + " in " + helper + "(" + expr(field(n,"right")) + "):",n);
            if (checkedAssignment) emit(indent + 1,"js_assign(" + reference(left) + ", \"=\", lambda: " + item + ")",left);
            else if (!simple) emit(indent + 1,"js_destructure(lambda: " + pattern(left, declares) + ", " + item + ")",left);
            controls_.push_back({Control::Loop}); loopBody(n,indent + 1); controls_.pop_back(); return;
        }
        if (t == "break_statement" || t == "continue_statement") {
            Node label = field(n,"label"); const bool cont = t == "continue_statement";
            if (!nil(label)) { emit(indent,"raise " + std::string(cont ? "js_label_continue(" : "js_label_break(") + quote(raw(label)) + ")",n); return; }
            for (auto it = controls_.rbegin(); it != controls_.rend(); ++it) {
                if (it->kind == Control::Label || (cont && it->kind == Control::Switch)) continue;
                if (!cont && it->kind == Control::Switch) { emit(indent,"raise js_switch_break()",n); return; }
                emit(indent,cont ? "continue" : "break",n); return;
            }
            emit(indent,unknown(n),n); return;
        }
        if (t == "switch_statement") { if (!readableSwitch(n,indent)) switchStatement(n,indent); return; }
        if (t == "try_statement") {
            emit(indent,"try:",n); suite(field(n,"body"),indent + 1);
            Node handler = field(n,"handler"), finalizer = field(n,"finalizer");
            if (!nil(handler)) {
                Node parameter = field(handler,"parameter"); const auto error = temporary();
                emit(indent,"except js_exception as " + error + ":",handler);
                if (!nil(parameter)) bind(parameter,"js_caught_value(" + error + ")",indent + 1,parameter);
                suite(field(handler,"body"),indent + 1);
            }
            if (!nil(finalizer)) { emit(indent,"finally:",finalizer); suite(finalizer,indent + 1); }
            return;
        }
        if (t == "labeled_statement") {
            const auto label = raw(field(n,"label")), error = temporary(); Node body = field(n,"body");
            Node target = body;
            while (type(target) == "labeled_statement") target = field(target,"body");
            const auto bt = type(target);
            if (bt == "for_statement" || bt == "for_in_statement" || bt == "while_statement" || bt == "do_statement") {
                auto& labels = loopLabels_[ts_node_start_byte(target)];
                if (std::find(labels.begin(),labels.end(),label) == labels.end()) labels.push_back(label);
            }
            emit(indent,"try:",n); controls_.push_back({Control::Label,{}, {},label}); suite(body,indent + 1); controls_.pop_back();
            emit(indent,"except js_label_break as " + error + ":",n);
            emit(indent + 1,"if js_label_name(" + error + ") != " + quote(label) + ":",n); emit(indent + 2,"raise",n);
            return;
        }
        if (t == "with_statement") { emit(indent,"with js_with(" + expr(field(n,"object")) + "):",n); suite(field(n,"body"),indent + 1); return; }
        if (t == "import_statement") { importStatement(n,indent); return; }
        if (t == "export_statement") { exportStatement(n,indent); return; }
        emit(indent,unknown(n),n);
    }
    void switchStatement(Node n, size_t indent) {
        const auto value = temporary(), selected = temporary();
        const auto cases = children(field(n,"body"));
        emit(indent,value + " = " + expr(field(n,"value")),n);
        emit(indent,selected + " = -1",n);
        int fallback = -1;
        for (size_t i = 0; i < cases.size(); ++i) {
            Node c = cases[i]; if (type(c) == "switch_default") { fallback = static_cast<int>(i); continue; }
            emit(indent,"if " + selected + " == -1 and js_strict_equal(" + value + ", " + expr(field(c,"value")) + "):",c);
            emit(indent + 1,selected + " = " + std::to_string(i),c);
        }
        if (fallback >= 0) { emit(indent,"if " + selected + " == -1:",n); emit(indent + 1,selected + " = " + std::to_string(fallback),n); }
        emit(indent,"try:",n); controls_.push_back({Control::Switch});
        if (cases.empty()) emit(indent + 1,"pass",n);
        for (size_t i = 0; i < cases.size(); ++i) {
            Node c = cases[i]; emit(indent + 1,"if 0 <= " + selected + " <= " + std::to_string(i) + ":",c);
            size_t before = result_.lineSource.size();
            Node test = field(c,"value");
            for (Node body : children(c)) if (nil(test) || !ts_node_eq(body,test)) stmt(body,indent + 2);
            if (before == result_.lineSource.size()) emit(indent + 2,"pass",c);
        }
        controls_.pop_back(); emit(indent,"except js_switch_break:",n); emit(indent + 1,"pass",n);
    }
    void importStatement(Node n, size_t indent) {
        const auto module = temporary(); emit(indent,module + " = js_import(" + expr(field(n,"source")) + ")",n);
        for (Node clause : children(n)) if (type(clause) == "import_clause") for (Node c : children(clause)) {
            if (type(c) == "identifier") bind(c,"js_get(" + module + ", \"default\")",indent,c);
            else if (type(c) == "namespace_import") bind(child(c),module,indent,c);
            else if (type(c) == "named_imports") for (Node spec : children(c)) {
                Node original = field(spec,"name"), alias = field(spec,"alias"); if (nil(alias)) alias = original;
                bind(alias,"js_import_binding(" + module + ", " + key(original) + ")",indent,spec);
            } else emit(indent,unknown(c),c);
        }
    }
    void exportStatement(Node n, size_t indent) {
        Node declarationNode = field(n,"declaration"), value = field(n,"value"), source = field(n,"source");
        if (!nil(declarationNode)) {
            stmt(declarationNode,indent);
            if (token(n,"default")) emit(indent,"js_export(\"default\", lambda: " + identifier(field(declarationNode,"name")) + ")",n);
            else if (type(declarationNode) == "lexical_declaration" || type(declarationNode) == "variable_declaration") {
                for (Node c : children(declarationNode)) {
                    Node id = field(c,"name"); emit(indent,"js_export_pattern(" + pattern(id) + ")",c);
                }
            } else emit(indent,"js_export(" + quote(raw(field(declarationNode,"name"))) + ", lambda: " + identifier(field(declarationNode,"name")) + ")",n);
        } else if (!nil(value)) emit(indent,"js_export_default(" + expr(value) + ")",n);
        else {
            std::vector<std::string> exports;
            for (Node c : children(n)) if (type(c) == "export_clause") for (Node spec : children(c)) {
                Node original = field(spec,"name"), alias = field(spec,"alias");
                exports.push_back("(" + key(original) + ", " + (nil(alias) ? key(original) : key(alias)) + ")");
            } else if (type(c) == "namespace_export") exports.push_back("(\"*\", " + key(child(c)) + ")");
            emit(indent,"js_export_bindings(" + (nil(source) ? "js_environment()" : "js_import(" + expr(source) + ")") + ", " + (exports.empty() ? "js_export_all" : list(exports)) + ")",n);
        }
    }
};
}
JavaScriptSourceResult TranslateJavaScriptAst(std::string_view source, const JavaScriptSourceOptions& options) {
    return AstTranslation(source,options).run();
}
}
