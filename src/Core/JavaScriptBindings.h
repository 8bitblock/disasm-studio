#pragma once
#include "JavaScriptSyntax.h"
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ds {

// Static lexical identity only. Temporal-dead-zone checks, per-iteration
// environments, closure activation and declaration instantiation remain runtime
// operations; an identifier's source position alone cannot establish execution.
class JavaScriptBindings {
public:
    struct Binding {
        std::string originalName, pythonName, kind;
        uint32_t scope = 0, declarationByte = 0, initializationEndByte = 0;
        bool perIteration = false;
    };
    std::string identifierName(TSNode node) const;
    const char* bindingKind(TSNode node) const;
    bool isBound(TSNode node) const;
    bool isFirstDeclaration(TSNode node) const;
    bool isPerIterationBinding(TSNode node) const;
    bool isBeforeInitialization(TSNode node) const;
    uint32_t scopeId(TSNode node) const;
    bool ok() const { return error.empty() && !cancelled; }
    const std::vector<Binding>& bindings() const { return bindings_; }
    std::string error;
    bool cancelled = false;

private:
    struct Identifier { uint32_t binding = 0, scope = 0; bool declaration = false, first = false; };
    std::vector<Binding> bindings_;
    std::unordered_map<uint32_t, Identifier> identifiers_;
    std::unordered_map<const void*, uint32_t> scopes_;
    friend class JavaScriptBindingBuilder;
};

JavaScriptBindings BuildJavaScriptBindings(TSNode root, std::string_view source,
    const std::function<bool()>& cancel = {});

} // namespace ds
