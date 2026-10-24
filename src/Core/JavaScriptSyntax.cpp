#include "JavaScriptSyntax.h"

#include <algorithm>
#include <chrono>
#include <limits>

extern "C" const TSLanguage* tree_sitter_javascript(void);

namespace ds {
namespace {
struct ParseContext {
    std::string_view source;
    const std::function<bool()>* cancel = nullptr;
    std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
    bool cancelled = false;
    bool timedOut = false;
    bool callbackFailed = false;
    bool shouldStop() noexcept {
        if (cancelled || timedOut || callbackFailed) return true;
        try { cancelled = cancel && *cancel && (*cancel)(); }
        catch (...) { callbackFailed = true; }
        timedOut = std::chrono::steady_clock::now() - start > std::chrono::seconds(30);
        return cancelled || timedOut || callbackFailed;
    }
};
const char* readSource(void* payload, uint32_t byte, TSPoint, uint32_t* count) noexcept {
    auto& context = *static_cast<ParseContext*>(payload);
    if (context.shouldStop() || byte >= context.source.size()) { *count = 0; return ""; }
    *count = static_cast<uint32_t>(std::min<size_t>(64 * 1024, context.source.size() - byte));
    return context.source.data() + byte;
}
bool progress(TSParseState* state) noexcept { return static_cast<ParseContext*>(state->payload)->shouldStop(); }
}

JavaScriptSyntaxTree ParseJavaScriptSyntax(std::string_view source,
    const std::function<bool()>& cancel, size_t maxBytes, size_t maxNodes) {
    JavaScriptSyntaxTree result;
    if (source.size() > maxBytes || source.size() > (std::numeric_limits<uint32_t>::max)()) {
        result.error = "JavaScript source exceeds the configured native parser byte limit.";
        return result;
    }
    ParseContext context{source, &cancel};
    if (context.shouldStop()) {
        result.cancelled = context.cancelled;
        if (!result.cancelled) result.error = "JavaScript parser cancellation callback failed.";
        return result;
    }
    std::unique_ptr<TSParser, decltype(&ts_parser_delete)> parser(ts_parser_new(), &ts_parser_delete);
    if (!parser || !ts_parser_set_language(parser.get(), tree_sitter_javascript())) {
        result.error = "Native JavaScript parser could not initialize its pinned grammar.";
        return result;
    }
    TSInput input{};
    input.payload = &context;
    input.read = readSource;
    input.encoding = TSInputEncodingUTF8;
    TSParseOptions options{};
    options.payload = &context;
    options.progress_callback = progress;
    result.tree.reset(ts_parser_parse_with_options(parser.get(), nullptr, input, options));
    auto stopResult = [&] {
        result.tree.reset();
        result.cancelled = context.cancelled;
        if (context.timedOut) result.error = "Native JavaScript parse exceeded its 30-second time bound.";
        else if (context.callbackFailed) result.error = "JavaScript parser cancellation callback failed.";
    };
    if (context.shouldStop()) { stopResult(); return result; }
    if (!result.tree) { result.error = "Native JavaScript parser did not return a syntax tree."; return result; }
    // Cursor traversal keeps validation memory constant, including deeply nested
    // hostile source. Count all concrete nodes, not only named expressions.
    TSTreeCursor cursor = ts_tree_cursor_new(result.root());
    bool finished = false;
    while (!finished) {
        const TSNode node = ts_tree_cursor_current_node(&cursor);
        if (uint64_t(result.nodeCount) >= maxNodes || result.nodeCount == (std::numeric_limits<uint32_t>::max)()) {
            result.error = "Native JavaScript syntax exceeds the configured node limit.";
            break;
        }
        ++result.nodeCount;
        if (ts_node_is_error(node) || ts_node_is_missing(node)) ++result.errorCount;
        if ((result.nodeCount & 1023u) == 0 && context.shouldStop()) break;
        if (ts_tree_cursor_goto_first_child(&cursor)) continue;
        while (!ts_tree_cursor_goto_next_sibling(&cursor)) {
            if (!ts_tree_cursor_goto_parent(&cursor)) { finished = true; break; }
        }
    }
    ts_tree_cursor_delete(&cursor);
    if (context.shouldStop()) stopResult();
    else if (!result.error.empty()) result.tree.reset();
    return result;
}
} // namespace ds
