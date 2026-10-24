#pragma once
#include <cstddef>
#include <string>
#include <string_view>

namespace ds::dap {
// DAP lengths count UTF-8 bytes, not characters. Framing limits are enforced
// before a JSON tree can be allocated.
inline constexpr size_t MaxMessageBytes = 4 * 1024 * 1024;
inline constexpr size_t MaxHeaderBytes = 8192;
class Framer {
public:
    enum class Result { NeedMore, Message, Error };
    bool append(std::string_view bytes);
    Result pop(std::string& body);
    const std::string& error() const { return error_; }
    void reset();
private:
    std::string buffer_, error_;
    size_t bodyBytes_ = 0;
    bool haveHeader_ = false;
};
std::string Frame(std::string_view json);
// Windows CommandLineToArgvW/CRT quoting, for an explicitly selected executable.
std::wstring QuoteWindowsArgument(std::wstring_view argument);
}
