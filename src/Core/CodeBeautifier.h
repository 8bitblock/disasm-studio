#pragma once
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace ds {

enum class CodeFormatLanguage { Python, PseudoC };

struct CodeFormatOptions {
    size_t lineWidth = 100;
    size_t indentWidth = 4;
    size_t maxInputBytes = 64 * 1024 * 1024;
    size_t maxOutputBytes = 96 * 1024 * 1024;
    size_t maxOutputLines = 2000000;
    std::function<bool()> cancelled;
};

// Every span copies an exact token/segment from input; whitespace between spans
// is formatting only. Spans are ordered in both coordinate systems.
struct CodeFormatSpan {
    uint32_t outputByte = 0, sourceByte = 0, length = 0;
};

struct CodeFormatResult {
    std::string text;
    std::vector<uint32_t> lineSource; // 1-based input line for each output line.
    std::vector<uint32_t> lineSourceByte; // Original UTF-8 offset for each line.
    std::vector<CodeFormatSpan> spans;
    bool complete = true;
    std::string diagnostic;
};

// These are presentation transforms. No identifiers, strings, operators or
// control flow may be rewritten. A failed format has no usable partial text.
CodeFormatResult BeautifyJavaScript(std::string_view source, const CodeFormatOptions& options = {});
CodeFormatResult BeautifyPseudocode(std::string_view source, CodeFormatLanguage language,
                                  const CodeFormatOptions& options = {});
size_t CodeFormatSourceOffset(const CodeFormatResult& result, size_t outputByte);
size_t CodeFormatOutputOffset(const CodeFormatResult& result, size_t sourceByte);

} // namespace ds
