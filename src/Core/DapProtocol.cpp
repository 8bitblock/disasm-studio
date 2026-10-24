#include "DapProtocol.h"
#include <charconv>
#include <cctype>

namespace ds::dap {
bool Framer::append(std::string_view bytes) {
    if (!error_.empty()) return false;
    if (bytes.size() > MaxMessageBytes + MaxHeaderBytes ||
        buffer_.size() > MaxMessageBytes + MaxHeaderBytes - bytes.size()) {
        error_ = "DAP buffered message exceeds the 4 MiB limit";
        return false;
    }
    buffer_.append(bytes);
    return true;
}
Framer::Result Framer::pop(std::string& body) {
    if (!error_.empty()) return Result::Error;
    if (!haveHeader_) {
        const auto end = buffer_.find("\r\n\r\n");
        if (end == std::string::npos) {
            if (buffer_.size() > MaxHeaderBytes) {
                error_ = "DAP header exceeds 8 KiB";
                return Result::Error;
            }
            return Result::NeedMore;
        }
        if (end > MaxHeaderBytes) {
            error_ = "DAP header exceeds 8 KiB";
            return Result::Error;
        }
        bool seenLength = false;
        size_t at = 0;
        while (at < end) {
            const auto lineEnd = buffer_.find("\r\n", at);
            const auto colon = buffer_.find(':', at);
            if (colon == std::string::npos || colon >= lineEnd) {
                error_ = "Malformed DAP header";
                return Result::Error;
            }
            std::string key = buffer_.substr(at, colon - at);
            for (auto& c : key) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (key == "content-length") {
                if (seenLength) { error_ = "Duplicate DAP Content-Length"; return Result::Error; }
                seenLength = true;
                size_t begin = colon + 1, finish = lineEnd;
                while (begin < finish && (buffer_[begin] == ' ' || buffer_[begin] == '\t')) ++begin;
                while (finish > begin && (buffer_[finish - 1] == ' ' || buffer_[finish - 1] == '\t')) --finish;
                size_t n = 0;
                const auto parsed = std::from_chars(buffer_.data() + begin, buffer_.data() + finish, n);
                if (parsed.ec != std::errc{} || parsed.ptr != buffer_.data() + finish ||
                    n == 0 || n > MaxMessageBytes) {
                    error_ = "Invalid or oversized DAP Content-Length";
                    return Result::Error;
                }
                bodyBytes_ = n;
            }
            at = lineEnd + 2;
        }
        if (!seenLength) { error_ = "Missing DAP Content-Length"; return Result::Error; }
        buffer_.erase(0, end + 4);
        haveHeader_ = true;
    }
    if (buffer_.size() < bodyBytes_) return Result::NeedMore;
    body.assign(buffer_.data(), bodyBytes_);
    buffer_.erase(0, bodyBytes_);
    haveHeader_ = false;
    bodyBytes_ = 0;
    return Result::Message;
}
void Framer::reset() { buffer_.clear(); error_.clear(); bodyBytes_ = 0; haveHeader_ = false; }
std::string Frame(std::string_view json) {
    return "Content-Length: " + std::to_string(json.size()) + "\r\n\r\n" + std::string(json);
}
std::wstring QuoteWindowsArgument(std::wstring_view argument) {
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (wchar_t c : argument) {
        if (c == L'\\') { ++slashes; continue; }
        result.append(c == L'"' ? slashes * 2 + 1 : slashes, L'\\');
        slashes = 0;
        result += c;
    }
    result.append(slashes * 2, L'\\');
    result += L'"';
    return result;
}
}
