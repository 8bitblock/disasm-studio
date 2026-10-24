#pragma once

// Static syntax only. These APIs parse source bytes; they cannot execute script.
#include "../../third_party/tree-sitter/lib/include/tree_sitter/api.h"
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace ds {

struct JavaScriptTreeDeleter {
    void operator()(TSTree* tree) const noexcept { if (tree) ts_tree_delete(tree); }
};

struct JavaScriptSyntaxTree {
    std::unique_ptr<TSTree, JavaScriptTreeDeleter> tree;
    std::string error;
    bool cancelled = false;
    uint32_t errorCount = 0;
    uint32_t nodeCount = 0;
    TSNode root() const noexcept { return tree ? ts_tree_root_node(tree.get()) : TSNode{}; }
    bool ok() const noexcept { return tree && error.empty() && !cancelled; }
};

// Nodes keep byte offsets into the caller's original UTF-8. The returned tree
// owns its storage independently of the parser. ERROR/missing nodes are counted
// without discarding the recoverable syntax tree. Limits/cancellation fail closed.
JavaScriptSyntaxTree ParseJavaScriptSyntax(std::string_view utf8,
    const std::function<bool()>& cancel = {}, size_t maxBytes = 16u * 1024u * 1024u,
    size_t maxNodes = 4'000'000);

} // namespace ds
