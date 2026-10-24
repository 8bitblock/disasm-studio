#include "JavaScriptBindings.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <unordered_set>
#include <utility>

namespace ds {
namespace {
using Node = TSNode;
constexpr uint32_t absent = (std::numeric_limits<uint32_t>::max)();
bool nil(Node n) { return ts_node_is_null(n); }
std::string_view type(Node n) { return nil(n) ? "" : ts_node_type(n); }
Node field(Node n, const char* name) { return ts_node_child_by_field_name(n, name, static_cast<uint32_t>(std::strlen(name))); }
bool same(Node a, Node b) { return !nil(a) && !nil(b) && ts_node_eq(a, b); }
bool function(Node n) {
    const auto t = type(n);
    return t == "function_declaration" || t == "function_expression" || t == "arrow_function" ||
        t == "generator_function" || t == "generator_function_declaration" || t == "method_definition";
}
bool identifier(Node n) {
    const auto t = type(n);
    return t == "identifier" || t == "undefined" || t == "shorthand_property_identifier" ||
        t == "shorthand_property_identifier_pattern";
}
std::string pythonName(std::string_view value) {
    std::string result;
    constexpr char hex[] = "0123456789abcdef";
    for (unsigned char c : value) {
        if ((c < 128 && std::isalnum(c)) || c == '_') result += static_cast<char>(c);
        else if (c == '$') result += "_dollar_";
        else { result += "_x"; result += hex[c >> 4]; result += hex[c & 15]; }
    }
    if (result.empty() || std::isdigit(static_cast<unsigned char>(result[0]))) result = "v_" + result;
    static const std::unordered_set<std::string> reserved = {
        "False","None","True","and","as","assert","async","await","break","class","continue","def",
        "del","elif","else","except","finally","for","from","global","if","import","in","is","lambda",
        "nonlocal","not","or","pass","raise","return","try","while","with","yield","match","case"};
    if (reserved.count(result) || result.rfind("js_", 0) == 0 || result.rfind("_js_", 0) == 0) result += "_value";
    return result;
}
std::string identifierText(std::string_view text) {
    std::string result;
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < text.size();) {
        if (text[i] != '\\' || i + 1 >= text.size() || text[i + 1] != 'u') { result += text[i++]; continue; }
        const size_t begin = i;
        i += 2;
        const bool braces = i < text.size() && text[i] == '{';
        if (braces) ++i;
        uint32_t value = 0;
        size_t digits = 0;
        while (i < text.size() && (braces ? text[i] != '}' : digits < 4) && digits < 6) {
            const int digit = hex(text[i]);
            if (digit < 0) break;
            value = value * 16 + static_cast<uint32_t>(digit); ++i; ++digits;
        }
        const bool valid = digits && (braces ? i < text.size() && text[i] == '}' : digits == 4) &&
            value <= 0x10ffff && !(value >= 0xd800 && value <= 0xdfff);
        if (!valid) { result += text[begin]; i = begin + 1; continue; }
        if (braces) ++i;
        if (value < 0x80) result += static_cast<char>(value);
        else if (value < 0x800) { result += static_cast<char>(0xc0 | value >> 6); result += static_cast<char>(0x80 | (value & 63)); }
        else if (value < 0x10000) {
            result += static_cast<char>(0xe0 | value >> 12); result += static_cast<char>(0x80 | ((value >> 6) & 63)); result += static_cast<char>(0x80 | (value & 63));
        } else {
            result += static_cast<char>(0xf0 | value >> 18); result += static_cast<char>(0x80 | ((value >> 12) & 63));
            result += static_cast<char>(0x80 | ((value >> 6) & 63)); result += static_cast<char>(0x80 | (value & 63));
        }
    }
    return result;
}
}

class JavaScriptBindingBuilder {
public:
    JavaScriptBindingBuilder(std::string_view source, const std::function<bool()>& cancel)
        : source_(source), cancel_(cancel) { scopes_.push_back({absent, 0, 0, false, {}}); }
    JavaScriptBindings run(Node root) {
        if (nil(root)) { result_.error = "Cannot resolve bindings without a JavaScript syntax tree."; return std::move(result_); }
        if (stopped()) return std::move(result_);
        std::vector<Item> stack{{root, 0, false}};
        size_t count = 0;
        while (!stack.empty()) {
            if ((++count & 1023) == 0 && stopped()) return std::move(result_);
            if (count > 4000000) { result_.error = "JavaScript binding inventory exceeds its node bound."; return std::move(result_); }
            Item item = stack.back(); stack.pop_back();
            Node n = item.node;
            auto scope = item.scope;
            const auto t = type(n);
            if (function(n)) {
                const bool declaration = t == "function_declaration" || t == "generator_function_declaration";
                Node name = field(n, "name");
                if (declaration && !nil(name)) declare(name, scope, "function", ts_node_end_byte(name));
                uint32_t enclosing = scope;
                if (!declaration && t != "method_definition" && !nil(name)) {
                    enclosing = newScope(scope, false, false);
                    declare(name, enclosing, "named-function", ts_node_end_byte(name));
                }
                const uint32_t parameters = newScope(enclosing, true, false);
                const uint32_t body = newScope(parameters, false, false);
                scopes_[body].varScope = body;
                parameterScopes_[body] = parameters;
                Node params = field(n, "parameters"), single = field(n, "parameter");
                if (!nil(params)) {
                    for (uint32_t i = 0; i < ts_node_named_child_count(params); ++i) {
                        Node p = ts_node_named_child(params, i);
                        declarePattern(p, parameters, "parameter", ts_node_end_byte(p));
                    }
                }
                if (!nil(single)) declarePattern(single, parameters, "parameter", ts_node_end_byte(single));
                result_.scopes_.try_emplace(n.id, parameters);
                Node bodyNode = field(n, "body");
                for (uint32_t i = ts_node_named_child_count(n); i > 0; --i) {
                    Node c = ts_node_named_child(n, i - 1);
                    uint32_t destination = scope;
                    if (same(c, params) || same(c, single)) destination = parameters;
                    else if (same(c, bodyNode)) destination = body;
                    else if (same(c, name) && !declaration && t != "method_definition") destination = enclosing;
                    stack.push_back({c, destination, same(c, bodyNode)});
                }
                continue;
            }
            if ((t == "statement_block" && !item.suppressBlock) || t == "switch_body" ||
                t == "for_statement" || t == "for_in_statement" || t == "catch_clause") {
                scope = newScope(scope, false, t == "for_statement" || t == "for_in_statement");
            }
            if (t == "class" || t == "class_declaration") {
                Node name = field(n, "name");
                if (t == "class_declaration" && !nil(name)) declare(name, scope, "class", ts_node_end_byte(n));
                const uint32_t inner = newScope(scope, false, false);
                if (!nil(name)) declare(name, inner, "named-class", ts_node_end_byte(n), t != "class_declaration");
                result_.scopes_.try_emplace(n.id, inner);
                for (uint32_t i = ts_node_named_child_count(n); i > 0; --i) {
                    Node c = ts_node_named_child(n, i - 1);
                    stack.push_back({c, same(c, name) && t == "class_declaration" ? scope : inner, false});
                }
                continue;
            }
            result_.scopes_.try_emplace(n.id, scope);
            if (t == "catch_clause") {
                Node p = field(n, "parameter");
                declarePattern(p, scope, "catch", nil(p) ? 0 : ts_node_end_byte(p));
            }
            if (t == "variable_declarator") {
                Node parent = ts_node_parent(n), target = field(n, "name");
                std::string kind = type(parent) == "variable_declaration" ? "var" : raw(field(parent, "kind"));
                if (kind.empty()) kind = "let";
                const auto destination = kind == "var" ? scopes_[scope].varScope : scope;
                declarePattern(target, destination, kind, ts_node_end_byte(n));
            }
            if (t == "for_in_statement") {
                std::string kind;
                for (uint32_t i = 0; i < ts_node_child_count(n); ++i) {
                    const auto ct = type(ts_node_child(n, i));
                    if (ct == "var" || ct == "let" || ct == "const") kind = ct;
                }
                if (!kind.empty()) {
                    Node left = field(n, "left");
                    declarePattern(left, kind == "var" ? scopes_[scope].varScope : scope, kind, ts_node_end_byte(left));
                }
            }
            if (t == "import_clause") {
                for (uint32_t i = 0; i < ts_node_named_child_count(n); ++i) {
                    Node c = ts_node_named_child(n, i);
                    if (identifier(c)) declare(c, scope, "import", ts_node_end_byte(c));
                    else if (type(c) == "namespace_import") {
                        Node name = ts_node_named_child(c, 0); declare(name, scope, "import", ts_node_end_byte(name));
                    } else if (type(c) == "named_imports") for (uint32_t j = 0; j < ts_node_named_child_count(c); ++j) {
                        Node spec = ts_node_named_child(c, j), alias = field(spec, "alias");
                        if (nil(alias)) alias = field(spec, "name");
                        if (identifier(alias)) declare(alias, scope, "import", ts_node_end_byte(alias));
                    }
                }
            }
            if (identifier(n)) identifiers_.push_back({n, scope});
            for (uint32_t i = ts_node_named_child_count(n); i > 0; --i)
                stack.push_back({ts_node_named_child(n, i - 1), scope, false});
        }
        if (stopped()) return std::move(result_);
        resolve();
        assignNames();
        return std::move(result_);
    }
private:
    struct Scope {
        uint32_t parent, varScope, domain;
        bool loop;
        std::unordered_map<std::string, uint32_t> names;
    };
    struct Item { Node node; uint32_t scope; bool suppressBlock; };
    std::string_view source_;
    const std::function<bool()>& cancel_;
    JavaScriptBindings result_;
    std::vector<Scope> scopes_;
    std::vector<std::pair<Node, uint32_t>> identifiers_;
    std::unordered_map<uint32_t, uint32_t> parameterScopes_;
    uint32_t nextDomain_ = 0;
    std::string raw(Node n) const {
        return nil(n) ? "" : std::string(source_.substr(ts_node_start_byte(n), ts_node_end_byte(n) - ts_node_start_byte(n)));
    }
    bool stopped() {
        try { if (cancel_ && cancel_()) result_.cancelled = true; }
        catch (...) { result_.error = "JavaScript binding cancellation callback failed."; }
        return result_.cancelled || !result_.error.empty();
    }
    uint32_t newScope(uint32_t parent, bool functionScope, bool loop) {
        const auto id = static_cast<uint32_t>(scopes_.size());
        scopes_.push_back({parent, functionScope ? id : scopes_[parent].varScope,
                           functionScope ? ++nextDomain_ : scopes_[parent].domain, loop, {}});
        return id;
    }
    uint32_t lookup(uint32_t scope, const std::string& name) const {
        for (; scope != absent; scope = scopes_[scope].parent) {
            if (const auto it = scopes_[scope].names.find(name); it != scopes_[scope].names.end()) return it->second;
        }
        return absent;
    }
    void declare(Node node, uint32_t scope, const std::string& kind, uint32_t initialized, bool record = true) {
        if (nil(node) || !identifier(node)) return;
        const std::string name = identifierText(raw(node));
        uint32_t binding = absent;
        if (const auto it = scopes_[scope].names.find(name); it != scopes_[scope].names.end()) binding = it->second;
        // A body var/function redeclaration of a parameter retains that binding.
        if (binding == absent && (kind == "var" || kind == "function")) {
            if (const auto p = parameterScopes_.find(scope); p != parameterScopes_.end()) {
                const auto it = scopes_[p->second].names.find(name);
                if (it != scopes_[p->second].names.end()) { binding = it->second; scopes_[scope].names[name] = binding; }
            }
        }
        const bool first = binding == absent;
        if (first) {
            binding = static_cast<uint32_t>(result_.bindings_.size());
            result_.bindings_.push_back({name, "", kind, scope, ts_node_start_byte(node), initialized,
                                        scopes_[scope].loop && (kind == "let" || kind == "const")});
            scopes_[scope].names[name] = binding;
        } else if (kind == "function" && result_.bindings_[binding].kind == "var") {
            result_.bindings_[binding].kind = "function";
        }
        if (record) result_.identifiers_[ts_node_start_byte(node)] = {binding, scope, true, first};
    }
    void declarePattern(Node pattern, uint32_t scope, const std::string& kind, uint32_t initialized) {
        if (nil(pattern)) return;
        std::vector<Node> todo{pattern};
        size_t count = 0;
        while (!todo.empty()) {
            if ((++count & 1023) == 0 && stopped()) return;
            Node n = todo.back(); todo.pop_back();
            const auto t = type(n);
            if (identifier(n)) declare(n, scope, kind, initialized);
            else if (t == "assignment_pattern" || t == "object_assignment_pattern") todo.push_back(field(n, "left"));
            else if (t == "pair_pattern") todo.push_back(field(n, "value"));
            else if (t == "array_pattern" || t == "object_pattern" || t == "rest_pattern") {
                for (uint32_t i = ts_node_named_child_count(n); i > 0; --i) todo.push_back(ts_node_named_child(n, i - 1));
            }
        }
    }
    void resolve() {
        std::unordered_map<std::string, uint32_t> globals;
        size_t count = 0;
        for (const auto& [node, scope] : identifiers_) {
            if ((++count & 1023) == 0 && stopped()) return;
            const auto byte = ts_node_start_byte(node);
            if (result_.identifiers_.count(byte)) continue;
            const auto name = identifierText(raw(node));
            auto binding = lookup(scope, name);
            if (binding == absent) {
                auto [it, inserted] = globals.try_emplace(name, static_cast<uint32_t>(result_.bindings_.size()));
                binding = it->second;
                if (inserted) result_.bindings_.push_back({name, "", "unbound", 0, 0, 0, false});
            }
            result_.identifiers_[byte] = {binding, scope, false, false};
        }
    }
    void assignNames() {
        // Parent scopes are numbered before children. Allocate in that order so
        // even a later source declaration is visible when naming inner shadows.
        std::vector<uint32_t> order(result_.bindings_.size());
        for (uint32_t i = 0; i < order.size(); ++i) order[i] = i;
        std::stable_sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
            return result_.bindings_[a].scope < result_.bindings_[b].scope;
        });
        std::unordered_map<uint32_t, std::unordered_set<std::string>> used;
        std::unordered_set<std::string> globalNames;
        for (const auto index : order) {
            auto& binding = result_.bindings_[index];
            if (binding.kind != "unbound") continue;
            const auto base = pythonName(binding.originalName);
            auto candidate = base;
            unsigned suffix = 2;
            while (!globalNames.insert(candidate).second) candidate = base + "_global_" + std::to_string(suffix++);
            binding.pythonName = std::move(candidate);
        }
        // A block-local Python assignment must not capture an otherwise unbound
        // global read elsewhere in the same emitted function.
        for (const auto& [byte, identifier] : result_.identifiers_) {
            const auto& binding = result_.bindings_[identifier.binding];
            if (binding.kind == "unbound") used[scopes_[identifier.scope].domain].insert(binding.pythonName);
        }
        size_t count = 0;
        for (const auto index : order) {
            if ((++count & 1023) == 0 && stopped()) return;
            auto& binding = result_.bindings_[index];
            if (binding.kind == "unbound") continue;
            std::string candidate = pythonName(binding.originalName);
            bool shadow = false;
            for (uint32_t scope = scopes_[binding.scope].parent; scope != absent; scope = scopes_[scope].parent) {
                for (const auto& [rawName, other] : scopes_[scope].names) {
                    if (other != index && result_.bindings_[other].pythonName == candidate) { shadow = true; break; }
                }
                if (shadow) break;
            }
            auto& domainNames = used[scopes_[binding.scope].domain];
            if (shadow || domainNames.count(candidate)) candidate += "_scope_" + std::to_string(binding.scope);
            unsigned suffix = 2;
            const auto scoped = candidate;
            while (!domainNames.insert(candidate).second) candidate = scoped + "_" + std::to_string(suffix++);
            binding.pythonName = std::move(candidate);
        }
    }
};

std::string JavaScriptBindings::identifierName(TSNode n) const {
    if (nil(n)) return {};
    const auto it = identifiers_.find(ts_node_start_byte(n));
    return it == identifiers_.end() ? std::string() : bindings_[it->second.binding].pythonName;
}
const char* JavaScriptBindings::bindingKind(TSNode n) const {
    if (nil(n)) return "unbound";
    const auto it = identifiers_.find(ts_node_start_byte(n));
    return it == identifiers_.end() ? "unbound" : bindings_[it->second.binding].kind.c_str();
}
bool JavaScriptBindings::isBound(TSNode n) const { return std::strcmp(bindingKind(n), "unbound") != 0; }
bool JavaScriptBindings::isFirstDeclaration(TSNode n) const {
    if (nil(n)) return false;
    const auto it = identifiers_.find(ts_node_start_byte(n));
    return it != identifiers_.end() && it->second.declaration && it->second.first;
}
bool JavaScriptBindings::isPerIterationBinding(TSNode n) const {
    if (nil(n)) return false;
    const auto it = identifiers_.find(ts_node_start_byte(n));
    return it != identifiers_.end() && bindings_[it->second.binding].perIteration;
}
bool JavaScriptBindings::isBeforeInitialization(TSNode n) const {
    if (nil(n)) return false;
    const auto it = identifiers_.find(ts_node_start_byte(n));
    if (it == identifiers_.end() || it->second.declaration) return false;
    const auto& binding = bindings_[it->second.binding];
    return (binding.kind == "let" || binding.kind == "const" || binding.kind == "class" || binding.kind == "parameter") &&
        ts_node_start_byte(n) < binding.initializationEndByte;
}
uint32_t JavaScriptBindings::scopeId(TSNode n) const {
    if (nil(n)) return 0;
    if (const auto it = identifiers_.find(ts_node_start_byte(n)); it != identifiers_.end()) return it->second.scope;
    const auto it = scopes_.find(n.id);
    return it == scopes_.end() ? 0 : it->second;
}
JavaScriptBindings BuildJavaScriptBindings(TSNode root, std::string_view source, const std::function<bool()>& cancel) {
    return JavaScriptBindingBuilder(source, cancel).run(root);
}
} // namespace ds
