#include "JavaScriptPackage.h"
#include "ArtifactWrite.h"
#include "Json.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <set>
#include <span>
#include <string_view>
#include <system_error>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#endif

namespace ds {
namespace {
namespace fs = std::filesystem;
constexpr size_t kHeaderLimit = 8u * 1024u * 1024u;
constexpr size_t kEntryLimit = 50'000;
constexpr size_t kDepthLimit = 64;
constexpr size_t kPathLimit = 4096;

fs::path fromUtf8(std::string_view value) {
    return fs::path(std::u8string(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}
std::string utf8(const fs::path& path) {
    const auto value = path.generic_u8string();
    return std::string(reinterpret_cast<const char*>(value.data()), value.size());
}
std::string lower(std::string text) {
    for (char& c : text) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return text;
}
bool cancelled(const SourceCancel& cancel) { return cancel && cancel(); }
SourceEntryKind entryKind(const std::string& name) {
    const auto slash = name.find_last_of("/\\");
    const auto base = lower(slash == std::string::npos ? name : name.substr(slash + 1));
    const auto dot = base.rfind('.');
    const auto ext = dot == std::string::npos ? std::string{} : base.substr(dot);
    if (ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".jsx") return SourceEntryKind::JavaScript;
    if (ext == ".ts" || ext == ".tsx" || ext == ".mts" || ext == ".cts") return SourceEntryKind::TypeScript;
    if (ext == ".json") return SourceEntryKind::Json;
    if (ext == ".html" || ext == ".htm") return SourceEntryKind::Html;
    if (ext == ".css") return SourceEntryKind::Css;
    static constexpr std::array<std::string_view, 40> text = {
        ".map", ".txt", ".md", ".markdown", ".yml", ".yaml", ".xml", ".svg", ".vue", ".svelte",
        ".scss", ".sass", ".less", ".ejs", ".hbs", ".handlebars", ".mustache", ".coffee", ".ini", ".toml",
        ".cfg", ".conf", ".env", ".sh", ".bat", ".cmd", ".ps1", ".py", ".lock", ".csv",
        ".tsv", ".log", ".json5", ".jsonc", ".gitignore", ".npmignore", ".npmrc", ".editorconfig", ".plist", ".flow"};
    if (std::find(text.begin(), text.end(), ext) != text.end()) return SourceEntryKind::Text;
    static constexpr std::array<std::string_view, 6> names = {"license", "readme", "changelog", "authors", "notice", "copying"};
    if (std::find(names.begin(), names.end(), dot == std::string::npos ? base : base.substr(0, dot)) != names.end())
        return SourceEntryKind::Text;
    return SourceEntryKind::Other;
}
bool routedKind(SourceEntryKind kind) {
    return kind == SourceEntryKind::JavaScript || kind == SourceEntryKind::TypeScript || kind == SourceEntryKind::Json ||
        kind == SourceEntryKind::Html || kind == SourceEntryKind::Css;
}
void appendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) out.push_back(static_cast<char>(cp));
    else if (cp < 0x800) { out.push_back(static_cast<char>(0xc0 | (cp >> 6))); out.push_back(static_cast<char>(0x80 | (cp & 0x3f))); }
    else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    } else {
        out.push_back(static_cast<char>(0xf0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
    }
}
constexpr uint32_t kReplacement = 0xfffd;
bool controlCodePoint(uint32_t cp) {
    return cp < 0x20 && cp != 0 && cp != '\t' && cp != '\n' && cp != '\r' && cp != 0x0b && cp != 0x0c && cp != 0x1b;
}
struct TextStats { uint64_t replaced = 0, invalidBytes = 0, multibyte = 0, nul = 0, controls = 0; };
void countCodePoint(TextStats& stats, uint32_t cp) {
    if (cp == 0) ++stats.nul;
    else if (controlCodePoint(cp)) ++stats.controls;
}
// Length of the well-formed UTF-8 sequence at i, or the negated length of its
// maximal invalid subpart (at least one byte), per the Encoding Standard.
std::ptrdiff_t utf8Step(std::string_view in, size_t i) {
    const unsigned char c = static_cast<unsigned char>(in[i]);
    if (c < 0x80) return 1;
    unsigned need = 0; unsigned char lo = 0x80, hi = 0xbf;
    if (c >= 0xc2 && c <= 0xdf) need = 1;
    else if (c == 0xe0) { need = 2; lo = 0xa0; }
    else if ((c >= 0xe1 && c <= 0xec) || c == 0xee || c == 0xef) need = 2;
    else if (c == 0xed) { need = 2; hi = 0x9f; }
    else if (c == 0xf0) { need = 3; lo = 0x90; }
    else if (c >= 0xf1 && c <= 0xf3) need = 3;
    else if (c == 0xf4) { need = 3; hi = 0x8f; }
    if (!need) return -1;
    size_t j = i + 1;
    for (unsigned k = 0; k < need; ++k, ++j) {
        if (j >= in.size()) return -static_cast<std::ptrdiff_t>(j - i);
        const unsigned char next = static_cast<unsigned char>(in[j]);
        if (next < (k ? 0x80 : lo) || next > (k ? 0xbf : hi)) return -static_cast<std::ptrdiff_t>(j - i);
    }
    return static_cast<std::ptrdiff_t>(j - i);
}
size_t utf8Sequence(std::string_view in, size_t i) {
    const auto step = utf8Step(in, i);
    return step > 0 ? static_cast<size_t>(step) : 0;
}
// WHATWG/Encoding Standard UTF-8 decoding: each maximal invalid subpart becomes
// one U+FFFD. Node's 'utf8' decoder and V8's script loader behave the same way.
TextStats decodeUtf8(std::string_view in, std::string& out) {
    TextStats stats;
    out.clear();
    out.reserve(in.size());
    for (size_t i = 0; i < in.size();) {
        const auto step = utf8Step(in, i);
        if (step < 0) {
            appendUtf8(out, kReplacement);
            ++stats.replaced;
            stats.invalidBytes += static_cast<uint64_t>(-step);
            i += static_cast<size_t>(-step);
            continue;
        }
        if (step == 1) countCodePoint(stats, static_cast<unsigned char>(in[i]));
        else ++stats.multibyte;
        out.append(in.data() + i, static_cast<size_t>(step));
        i += static_cast<size_t>(step);
    }
    return stats;
}
TextStats decodeUtf16(std::string_view in, bool bigEndian, std::string& out) {
    TextStats stats;
    out.clear();
    out.reserve(in.size() + in.size() / 2);
    auto unit = [&](size_t i) -> uint32_t {
        const auto a = static_cast<unsigned char>(in[i]), b = static_cast<unsigned char>(in[i + 1]);
        return bigEndian ? (uint32_t(a) << 8) | b : (uint32_t(b) << 8) | a;
    };
    size_t i = 0;
    for (; i + 1 < in.size(); i += 2) {
        uint32_t cp = unit(i);
        if (cp >= 0xd800 && cp <= 0xdbff && i + 3 < in.size()) {
            const uint32_t low = unit(i + 2);
            if (low >= 0xdc00 && low <= 0xdfff) {
                cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                i += 2;
                appendUtf8(out, cp);
                ++stats.multibyte;
                continue;
            }
        }
        if (cp >= 0xd800 && cp <= 0xdfff) { appendUtf8(out, kReplacement); ++stats.replaced; stats.invalidBytes += 2; continue; }
        countCodePoint(stats, cp);
        if (cp >= 0x80) ++stats.multibyte;
        appendUtf8(out, cp);
    }
    if (i < in.size()) { appendUtf8(out, kReplacement); ++stats.replaced; ++stats.invalidBytes; }
    return stats;
}
// Encoding Standard windows-1252: 0x80-0x9F use the Windows table; the five
// unassigned bytes map to the matching C1 control, so no byte is lost.
constexpr std::array<uint16_t, 32> kWindows1252High = {
    0x20ac, 0x0081, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008d, 0x017d, 0x008f,
    0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x009d, 0x017e, 0x0178};
TextStats decodeWindows1252(std::string_view in, std::string& out) {
    const auto& high = kWindows1252High;
    TextStats stats;
    out.clear();
    out.reserve(in.size() + in.size() / 4);
    for (const char byte : in) {
        const auto c = static_cast<unsigned char>(byte);
        const uint32_t cp = c >= 0x80 && c < 0xa0 ? high[c - 0x80] : c;
        countCodePoint(stats, cp);
        if (cp >= 0x80) ++stats.multibyte;
        appendUtf8(out, cp);
    }
    return stats;
}
// BOM-less UTF-16 is recognised only when NUL bytes sit almost exclusively in one
// byte lane, as ASCII-range UTF-16 text does.
int utf16Lane(std::string_view bytes) {
    const size_t sample = (std::min<size_t>)(bytes.size(), 64 * 1024) & ~size_t(1);
    const size_t pairs = sample / 2;
    if (pairs < 2) return 0;
    size_t even = 0, odd = 0;
    for (size_t i = 0; i < sample; i += 2) {
        even += bytes[i] == '\0';
        odd += bytes[i + 1] == '\0';
    }
    if (odd * 10 >= pairs * 3 && even * 50 <= pairs) return 1;  // little-endian
    if (even * 10 >= pairs * 3 && odd * 50 <= pairs) return 2;  // big-endian
    return 0;
}
bool controlHeavy(const TextStats& stats, uint64_t units) {
    return units && (stats.nul + stats.controls) * 100 > units;
}
bool forcedBinaryFormat(std::string_view format) {
    return !format.empty() && format != "PDF document";
}
bool validText(std::string_view text) {
    for (size_t i = 0; i < text.size();) {
        const unsigned char c = static_cast<unsigned char>(text[i++]);
        if (c < 0x80) {
            if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') return false;
            continue;
        }
        unsigned int cp = 0, count = 0, minimum = 0;
        if (c >= 0xc2 && c <= 0xdf) { cp = c & 0x1f; count = 1; minimum = 0x80; }
        else if (c >= 0xe0 && c <= 0xef) { cp = c & 0x0f; count = 2; minimum = 0x800; }
        else if (c >= 0xf0 && c <= 0xf4) { cp = c & 7; count = 3; minimum = 0x10000; }
        else return false;
        if (count > text.size() - i) return false;
        for (unsigned int n = 0; n < count; ++n) {
            const unsigned char next = static_cast<unsigned char>(text[i++]);
            if ((next & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (next & 0x3f);
        }
        if (cp < minimum || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
    }
    return true;
}
bool safePart(std::string_view part) {
    if (part.empty() || part == "." || part == ".." || part.size() > 255 || !validText(part)) return false;
    for (const char c : part) if (c == '/' || c == '\\' || c == ':' || static_cast<unsigned char>(c) < 0x20) return false;
    return true;
}
bool safeRelative(std::string_view path) {
    if (path.empty() || path.size() > kPathLimit) return false;
    size_t begin = 0;
    while (begin < path.size()) {
        const size_t end = path.find('/', begin);
        if (!safePart(path.substr(begin, end == std::string_view::npos ? path.size() - begin : end - begin))) return false;
        if (end == std::string_view::npos) return true;
        begin = end + 1;
    }
    return false;
}
bool isLink(const fs::path& path, std::error_code& error) {
    const auto status = fs::symlink_status(path, error);
    if (error) return false;
    if (fs::is_symlink(status)) return true;
#ifdef _WIN32
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        error = std::error_code(static_cast<int>(GetLastError()), std::system_category());
        return false;
    }
    return (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    return false;
#endif
}
bool confinedPath(const fs::path& root, const std::string& relative, fs::path& out) {
    if (!safeRelative(relative)) return false;
    out = root;
    std::error_code error;
    for (const auto& part : fromUtf8(relative)) {
        out /= part;
        if (isLink(out, error) || error) return false;
    }
    return true;
}

// Keep a read-only handle open throughout metadata/range inspection. Windows
// refuses writers/deleters while this handle exists and verifies the resolved
// handle path so a replaced intermediate junction cannot escape confinement.
class SourceFile {
public:
    uint64_t size = 0, stamp = 0, identity = 0;
    std::string error;
    explicit SourceFile(const fs::path& path) {
#ifdef _WIN32
        handle_ = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) { error = "Cannot open source file for a stable read."; return; }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(handle_, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
            error = "Source is not an ordinary file (links are unsupported)."; return;
        }
        std::wstring finalPath(32768, L'\0');
        const DWORD length = GetFinalPathNameByHandleW(handle_, finalPath.data(),
                                                       static_cast<DWORD>(finalPath.size()), FILE_NAME_NORMALIZED);
        if (!length || length >= finalPath.size()) { error = "Cannot verify source file location."; return; }
        finalPath.resize(length);
        auto clean = [](std::wstring value) {
            if (value.rfind(L"\\\\?\\UNC\\", 0) == 0) value = L"\\\\" + value.substr(8);
            else if (value.rfind(L"\\\\?\\", 0) == 0) value.erase(0, 4);
            std::replace(value.begin(), value.end(), L'/', L'\\');
            return value;
        };
        const auto actual = clean(finalPath);
        const auto expected = clean(path.lexically_normal().wstring());
        if (CompareStringOrdinal(actual.c_str(), static_cast<int>(actual.size()), expected.c_str(),
                                 static_cast<int>(expected.size()), TRUE) != CSTR_EQUAL) {
            error = "Source file location changed or passes through a link."; return;
        }
        size = (uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
        stamp = (uint64_t(info.ftLastWriteTime.dwHighDateTime) << 32) | info.ftLastWriteTime.dwLowDateTime;
        identity = (uint64_t(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
#else
        struct stat info{};
        if (::lstat(path.c_str(), &info) || !S_ISREG(info.st_mode)) { error = "Source is not an ordinary file."; return; }
        size = static_cast<uint64_t>(info.st_size);
        stamp = uint64_t(info.st_mtim.tv_sec) * 1'000'000'000 + uint64_t(info.st_mtim.tv_nsec);
        identity = static_cast<uint64_t>(info.st_ino);
        stream_.open(path, std::ios::binary);
        if (!stream_) error = "Cannot open source file.";
#endif
    }
    ~SourceFile() {
#ifdef _WIN32
        if (handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
#endif
    }
    SourceFile(const SourceFile&) = delete;
    SourceFile& operator=(const SourceFile&) = delete;
    bool read(uint64_t offset, size_t length, std::string& data, const SourceCancel& cancel) {
        data.clear();
        if (!error.empty()) return false;
        if (offset > size || uint64_t(length) > size - offset) { error = "Source range is outside its file."; return false; }
        if (cancelled(cancel)) return false;
        data.resize(length);
#ifdef _WIN32
        LARGE_INTEGER where{};
        where.QuadPart = static_cast<LONGLONG>(offset);
        if (offset > uint64_t((std::numeric_limits<LONGLONG>::max)()) ||
            !SetFilePointerEx(handle_, where, nullptr, FILE_BEGIN)) { error = "Cannot seek to source range."; data.clear(); return false; }
#else
        if (offset > uint64_t((std::numeric_limits<std::streamoff>::max)())) { error = "Source offset is unsupported."; data.clear(); return false; }
        stream_.seekg(static_cast<std::streamoff>(offset));
#endif
        for (size_t done = 0; done < length;) {
            if (cancelled(cancel)) { data.clear(); return false; }
            const size_t chunk = std::min<size_t>(64 * 1024, length - done);
#ifdef _WIN32
            DWORD received = 0;
            if (!ReadFile(handle_, data.data() + done, static_cast<DWORD>(chunk), &received, nullptr) || received != chunk) {
#else
            if (!stream_.read(data.data() + done, static_cast<std::streamsize>(chunk))) {
#endif
                error = "Source read was incomplete."; data.clear(); return false;
            }
            done += chunk;
        }
        return true;
    }
private:
#ifdef _WIN32
    HANDLE handle_ = INVALID_HANDLE_VALUE;
#else
    std::ifstream stream_;
#endif
};

bool sameFile(const SourceFile& file, uint64_t size, uint64_t stamp, uint64_t identity) {
    return file.error.empty() && file.size == size && file.stamp == stamp && file.identity == identity;
}
void readability(SourceEntry& entry) {
    entry.readable = false;
    entry.limitation.clear();
    if (entry.link) entry.limitation = "Symbolic links are listed but not followed.";
    else if (entry.size > kSourceTextLimit) entry.limitation = "Entry exceeds the 16 MiB viewer limit; nothing was truncated.";
    else entry.readable = true;
}
std::string nativeUtf8(fs::path path) {
    path.make_preferred();
    const auto value = path.u8string();
    return std::string(reinterpret_cast<const char*>(value.data()), value.size());
}
// Metadata strings are copied as bounded single-line text.
std::string metadataText(const json::Value* value, size_t limit = 256) {
    if (!value || !value->isStr() || value->str.size() > limit * 4 || !validText(value->str)) return {};
    std::string text = value->str;
    for (char& c : text) if (c == '\n' || c == '\r' || c == '\t') c = ' ';
    if (text.size() > limit) {
        size_t cut = limit;
        while (cut && (static_cast<unsigned char>(text[cut]) & 0xc0) == 0x80) --cut;
        text.resize(cut);
        text += "...";
    }
    return text;
}
uint32_t u32(const char* p) {
    return uint32_t(static_cast<unsigned char>(p[0])) |
        (uint32_t(static_cast<unsigned char>(p[1])) << 8) |
        (uint32_t(static_cast<unsigned char>(p[2])) << 16) |
        (uint32_t(static_cast<unsigned char>(p[3])) << 24);
}
bool decimal(const json::Value* value, uint64_t& out) {
    if (!value || !value->isStr() || value->str.empty() || value->str.size() > 20) return false;
    out = 0;
    for (const char c : value->str) {
        if (c < '0' || c > '9' || out > ((std::numeric_limits<uint64_t>::max)() - uint64_t(c - '0')) / 10) return false;
        out = out * 10 + uint64_t(c - '0');
    }
    return true;
}
bool byteSize(const json::Value* value, uint64_t& out) {
    if (!value || !value->isNum() || !std::isfinite(value->num) || value->num < 0 ||
        value->num > 9007199254740991.0 || std::floor(value->num) != value->num) return false;
    out = static_cast<uint64_t>(value->num);
    return true;
}
bool uniqueKeys(const json::Value& value) {
    std::set<std::string> seen;
    for (const auto& member : value.obj) if (!seen.insert(member.first).second) return false;
    return true;
}
json::JsonParseLimits headerLimits() {
    json::JsonParseLimits limits;
    limits.maxDepth = 2 * kDepthLimit + 8;
    limits.maxNodes = 500'000;
    limits.maxStringBytes = kHeaderLimit;
    limits.maxContainerEntries = kEntryLimit;
    limits.maxStringTokenBytes = kHeaderLimit;
    return limits;
}
bool addArchiveTree(SourcePackage& package, const json::Value& tree, const std::string& prefix,
                    uint64_t dataBase, size_t depth, bool inheritedUnpacked, const SourceCancel& cancel) {
    if (cancelled(cancel)) { package.cancelled = true; return false; }
    if (!tree.isObj() || !uniqueKeys(tree) || depth > kDepthLimit) {
        package.error = "Invalid or excessively nested ASAR directory."; return false;
    }
    for (const auto& member : tree.obj) {
        if (cancelled(cancel)) { package.cancelled = true; return false; }
        if (!safePart(member.first) || !member.second.isObj() || !uniqueKeys(member.second)) {
            package.error = "Invalid, duplicate or unsafe ASAR entry."; return false;
        }
        const std::string name = prefix + member.first;
        if (name.size() > kPathLimit || package.entries.size() >= kEntryLimit) {
            package.error = "ASAR path or entry count exceeds the inspection limit."; return false;
        }
        const auto& node = member.second;
        const auto* unpacked = node.find("unpacked");
        if (unpacked && unpacked->type != json::Type::Bool) { package.error = "Invalid ASAR unpacked flag."; return false; }
        const bool isUnpacked = inheritedUnpacked || (unpacked && unpacked->b);
        const auto* files = node.find("files");
        const auto* link = node.find("link");
        if (files) {
            if (link || node.find("offset") || node.find("size")) { package.error = "Conflicting ASAR entry kinds."; return false; }
            if (!addArchiveTree(package, *files, name + '/', dataBase, depth + 1, isUnpacked, cancel)) return false;
            continue;
        }
        SourceEntry entry;
        entry.path = name;
        entry.kind = entryKind(name);
        entry.unpacked = isUnpacked;
        if (link) {
            if (!link->isStr() || link->str.empty() || node.find("offset") || node.find("size")) {
                package.error = "Invalid ASAR link entry."; return false;
            }
            entry.link = true;
        } else {
            if (!byteSize(node.find("size"), entry.size)) { package.error = "Invalid ASAR file size."; return false; }
            if (!entry.unpacked) {
                uint64_t relative = 0;
                if (!decimal(node.find("offset"), relative) || relative > package.fileSize - dataBase ||
                    entry.size > package.fileSize - dataBase - relative) {
                    package.error = "ASAR file range is outside the archive."; return false;
                }
                entry.offset = dataBase + relative;
            }
        }
        readability(entry);
        if (entry.unpacked && entry.readable) {
            entry.readable = false;
            entry.limitation = "Unpacked ASAR sidecar has not been inspected.";
        }
        package.entries.push_back(std::move(entry));
    }
    return true;
}
// Unpacked entries live in "<archive>.unpacked/<path>". Each is resolved through
// the same confined, link-free open as directory packages and must match the
// header's size; its identity is captured for later stable reads.
void resolveUnpacked(SourcePackage& package, const fs::path& archive, const SourceCancel& cancel) {
    const bool any = std::any_of(package.entries.begin(), package.entries.end(),
        [](const SourceEntry& entry) { return entry.unpacked && !entry.link; });
    if (!any) return;
    fs::path root = archive;
    root += ".unpacked";
    std::error_code error;
    const bool directory = fs::is_directory(root, error) && !error;
    const bool rootLink = directory && (isLink(root, error) || error);
    if (!directory || rootLink) {
        for (auto& entry : package.entries)
            if (entry.unpacked && !entry.link)
                entry.limitation = rootLink ? "The adjacent .unpacked directory is a link; it is not followed."
                                            : "Unpacked ASAR sidecar directory is not present beside the archive.";
        package.warnings.push_back(rootLink ? "The adjacent .unpacked directory is a link and was not read."
                                            : "Entries are marked unpacked but no adjacent .unpacked directory exists.");
        return;
    }
    package.unpackedPath = utf8(root);
    size_t missing = 0;
    for (auto& entry : package.entries) {
        if (!entry.unpacked || entry.link) continue;
        if (cancelled(cancel)) { package.cancelled = true; return; }
        fs::path path;
        if (!confinedPath(root, entry.path, path)) { entry.limitation = "Unpacked sidecar path is unsafe or passes through a link."; continue; }
        if (!fs::is_regular_file(path, error) || error) {
            error.clear();
            entry.limitation = "Unpacked ASAR sidecar is missing.";
            ++missing;
            continue;
        }
        SourceFile file(path);
        if (!file.error.empty()) { entry.limitation = file.error; continue; }
        if (file.size != entry.size) { entry.limitation = "Unpacked sidecar size differs from the archive header."; continue; }
        entry.fileStamp = file.stamp;
        entry.fileIdentity = file.identity;
        readability(entry);
    }
    if (missing) package.warnings.push_back(std::to_string(missing) + " unpacked sidecar file(s) are missing from the .unpacked directory.");
}
// Chromium Pickle framing: [4][headerSize] then [headerSize-4][textSize][JSON][pad<4].
struct AsarHeader {
    uint32_t headerSize = 0;
    std::string text;
    json::Value root;
};
bool readAsarHeader(SourceFile& file, AsarHeader& header, std::string& error, const SourceCancel& cancel) {
    std::string first;
    if (!file.read(0, 16, first, cancel)) { error = file.error; return false; }
    const uint32_t sizePayload = u32(first.data());
    const uint32_t headerSize = u32(first.data() + 4);
    const uint32_t headerPayload = u32(first.data() + 8);
    const uint32_t textSize = u32(first.data() + 12);
    if (sizePayload != 4 || headerSize < 8 || headerSize > kHeaderLimit ||
        headerSize > file.size - 8 || headerPayload != headerSize - 4 ||
        textSize > headerSize - 8 || headerSize - 8 - textSize > 3 || (headerSize & 3)) {
        error = "Invalid or oversized ASAR Pickle header."; return false;
    }
    if (!file.read(16, textSize, header.text, cancel)) { error = file.error; return false; }
    if (!validText(header.text) || !json::Parse(header.text, header.root, headerLimits()) || !header.root.isObj() ||
        !uniqueKeys(header.root) || !header.root.find("files")) {
        error = "Invalid or over-limit ASAR JSON header."; return false;
    }
    header.headerSize = headerSize;
    return true;
}
bool loadAsar(SourcePackage& package, const fs::path& path, const SourceCancel& cancel) {
    package.kind = SourcePackageKind::Asar;
    SourceFile file(path);
    if (!file.error.empty()) { package.error = file.error; return false; }
    package.fileSize = file.size; package.fileStamp = file.stamp; package.fileIdentity = file.identity;
    AsarHeader header;
    if (!readAsarHeader(file, header, package.error, cancel)) { package.cancelled = cancelled(cancel); return false; }
    if (!addArchiveTree(package, *header.root.find("files"), "", 8ull + header.headerSize, 0, false, cancel)) return false;
    resolveUnpacked(package, path, cancel);
    if (package.cancelled) return false;
    package.warnings.push_back("Archive integrity hashes are not verified; displayed source is decoded from the stored bytes.");
    return true;
}
void enumerateDirectory(SourcePackage& package, const fs::path& root, const SourceCancel& cancel) {
    package.kind = SourcePackageKind::Directory;
    std::error_code error;
    fs::recursive_directory_iterator cursor(root, fs::directory_options::none, error), end;
    size_t visited = 0;
    while (!error && cursor != end) {
        if (cancelled(cancel)) { package.cancelled = true; return; }
        if (++visited > kEntryLimit) { package.warnings.push_back("Directory inventory stopped at the 50,000-node limit."); break; }
        const auto path = cursor->path();
        const auto relative = utf8(path.lexically_relative(root));
        const bool link = isLink(path, error);
        if (error) break;
        const bool directory = cursor->is_directory(error);
        if (error) break;
        if (link) {
            cursor.disable_recursion_pending();
            SourceEntry entry;
            entry.path = relative; entry.kind = entryKind(relative); entry.link = true;
            readability(entry); package.entries.push_back(std::move(entry));
        } else if (directory) {
            if (cursor.depth() >= static_cast<int>(kDepthLimit) || path.filename() == ".git") {
                cursor.disable_recursion_pending();
                if (package.warnings.size() < 32) package.warnings.push_back("Skipped directory: " + relative);
            }
        } else if (cursor->is_regular_file(error) && safeRelative(relative)) {
            SourceEntry entry;
            entry.path = relative; entry.kind = entryKind(relative);
            SourceFile file(path);
            if (file.error.empty()) {
                entry.size = file.size; entry.fileStamp = file.stamp; entry.fileIdentity = file.identity;
                readability(entry);
            } else entry.limitation = file.error;
            package.entries.push_back(std::move(entry));
        }
        cursor.increment(error);
    }
    if (error) package.warnings.push_back("Directory inventory is incomplete: " + error.message());
}
void manifest(SourcePackage& package, const SourceCancel& cancel) {
    const auto found = std::find_if(package.entries.begin(), package.entries.end(), [](const SourceEntry& entry) { return entry.path == "package.json"; });
    if (found == package.entries.end() || !found->readable) return;
    if (found->size > 1024 * 1024) { package.warnings.push_back("package.json exceeds the 1 MiB metadata limit."); return; }
    const auto read = ReadSourceEntry(package, static_cast<size_t>(found - package.entries.begin()), cancel);
    if (read.cancelled) { package.cancelled = true; return; }
    if (!read.ok()) { package.warnings.push_back("Cannot inspect package.json: " + read.error); return; }
    if (read.binary()) { package.warnings.push_back("package.json is not text: " + read.decoding.reason); return; }
    auto limits = headerLimits();
    limits.maxDepth = 32; limits.maxNodes = 20'000; limits.maxStringBytes = 1024 * 1024;
    json::Value value;
    std::string_view manifestText = read.text;
    if (manifestText.rfind("\xEF\xBB\xBF", 0) == 0) manifestText.remove_prefix(3); // UTF-8 BOM
    if (!json::Parse(std::string(manifestText), value, limits) || !value.isObj()) { package.warnings.push_back("package.json metadata is invalid or exceeds inspection limits."); return; }
    const std::string name = value.getStr("name");
    if (!name.empty() && name.size() <= 256 && validText(name)) package.name = name;
    package.version = metadataText(value.find("version"), 64);
    package.description = metadataText(value.find("description"), 512);
    package.productName = metadataText(value.find("productName"));
    package.license = metadataText(value.find("license"), 64);
    if (const auto* author = value.find("author")) {
        package.author = author->isObj() ? metadataText(author->find("name")) : metadataText(author);
    }
    for (const char* group : {"dependencies", "optionalDependencies", "devDependencies"}) {
        const auto* deps = value.find(group);
        if (!deps || !deps->isObj()) continue;
        const bool dev = std::string_view(group) == "devDependencies";
        for (const auto& member : deps->obj) {
            if (!validText(member.first) || member.first.size() > 214) continue;
            const auto range = metadataText(&member.second, 128);
            if (member.first == "electron" && package.electronVersion.empty()) package.electronVersion = range;
            if (dev) continue;
            if (package.dependencies.size() >= 512) { package.dependenciesTruncated = true; break; }
            package.dependencies.emplace_back(member.first, range);
        }
    }
    std::string main = value.getStr("main");
    while (main.rfind("./", 0) == 0) main.erase(0, 2);
    if (main.empty()) main = "index.js";
    if (!safeRelative(main)) { package.warnings.push_back("package.json main path is unsafe or unsupported."); return; }
    const std::array<std::string, 4> candidates = {main, main + ".js", main + ".json", main + "/index.js"};
    for (const auto& candidate : candidates) {
        const auto entry = std::find_if(package.entries.begin(), package.entries.end(), [&](const SourceEntry& item) { return item.path == candidate && item.readable; });
        if (entry != package.entries.end()) { package.entryPath = candidate; return; }
    }
    package.warnings.push_back("The declared/default main entry was not found as readable source.");
}
} // namespace

bool IsSourcePackagePath(const std::string& path) {
    const auto dot = path.rfind('.');
    return routedKind(entryKind(path)) || (dot != std::string::npos && lower(path.substr(dot)) == ".asar");
}
const char* SourceEntryKindName(SourceEntryKind kind) {
    switch (kind) {
    case SourceEntryKind::JavaScript: return "JavaScript";
    case SourceEntryKind::TypeScript: return "TypeScript";
    case SourceEntryKind::Json: return "JSON";
    case SourceEntryKind::Html: return "HTML";
    case SourceEntryKind::Css: return "CSS";
    case SourceEntryKind::Text: return "Text";
    default: return "Other";
    }
}
const char* SourceTextEncodingName(SourceTextEncoding encoding) {
    switch (encoding) {
    case SourceTextEncoding::Auto: return "Auto";
    case SourceTextEncoding::Utf8: return "UTF-8";
    case SourceTextEncoding::Utf16Le: return "UTF-16 LE";
    case SourceTextEncoding::Utf16Be: return "UTF-16 BE";
    case SourceTextEncoding::Windows1252: return "Windows-1252";
    case SourceTextEncoding::Bytes: return "Bytes (hex)";
    }
    return "Unknown";
}

std::string IdentifySourceBinary(std::string_view b) {
    auto at = [&](size_t i) { return i < b.size() ? static_cast<unsigned char>(b[i]) : 0u; };
    auto starts = [&](std::string_view magic) { return b.substr(0, magic.size()) == magic; };
    if (b.size() >= 64 && starts("MZ")) {
        const uint32_t pe = at(60) | (at(61) << 8) | (at(62) << 16) | (uint32_t(at(63)) << 24);
        if (pe <= b.size() - 4 && b.substr(pe, 4) == std::string_view("PE\0\0", 4)) {
            const uint16_t characteristics = static_cast<uint16_t>(pe + 23 < b.size() ? at(pe + 22) | (at(pe + 23) << 8) : 0);
            return (characteristics & 0x2000) ? "Windows PE DLL (native module)" : "Windows PE image";
        }
    }
    if (starts("\x7f" "ELF")) return "ELF image";
    if (b.size() >= 4) {
        const uint32_t be = (at(0) << 24) | (at(1) << 16) | (at(2) << 8) | at(3);
        if (be == 0xfeedfaceu || be == 0xfeedfacfu || be == 0xcefaedfeu || be == 0xcffaedfeu) return "Mach-O image";
        if (be == 0xcafebabeu) return "Mach-O universal binary or Java class";
        // V8 code-cache/snapshot data (for example bytenode .jsc) begins with
        // 0xC0DE0000 xor a build constant, little-endian.
        if (at(3) == 0xc0 && at(2) == 0xde) return "V8 code cache (compiled bytecode)";
    }
    if (starts(std::string_view("\0asm", 4))) return "WebAssembly module";
    if (starts("\x89PNG\r\n\x1a\n")) return "PNG image";
    if (starts("\xff\xd8\xff")) return "JPEG image";
    if (starts("GIF87a") || starts("GIF89a")) return "GIF image";
    if (starts("RIFF") && b.size() >= 12 && b.substr(8, 4) == "WEBP") return "WebP image";
    if (b.size() >= 6 && starts(std::string_view("\0\0\1\0", 4))) return "Windows icon";
    if (starts("PK\x03\x04") || starts("PK\x05\x06")) return "ZIP archive";
    if (starts("\x1f\x8b")) return "gzip stream";
    if (starts("wOFF") || starts("wOF2")) return "WOFF font";
    if (b.size() >= 12 && (starts(std::string_view("\0\1\0\0", 4)) || starts("OTTO"))) return "TrueType/OpenType font";
    if (starts(std::string_view("SQLite format 3\0", 16))) return "SQLite database";
    if (b.size() >= 16 && starts(std::string_view("\4\0\0\0", 4))) return "ASAR archive";
    if (starts("%PDF-")) return "PDF document";
    return {};
}

SourceDecoding DecodeSourceBytes(std::string_view bytes, std::string& text, SourceTextEncoding requested, bool preferUtf8) {
    SourceDecoding result;
    text.clear();
    result.requested = requested != SourceTextEncoding::Auto;
    result.format = IdentifySourceBinary(bytes);
    auto finish = [&](SourceTextEncoding encoding, const TextStats& stats, bool exact) {
        result.encoding = encoding;
        result.replaced = stats.replaced;
        result.controls = stats.controls;
        result.nulBytes = stats.nul;
        result.exact = exact && stats.replaced == 0;
        return result;
    };
    auto asBytes = [&](std::string reason) {
        text.clear();
        result.encoding = SourceTextEncoding::Bytes;
        result.exact = true;
        result.reason = std::move(reason);
        return result;
    };
    const bool bom8 = bytes.rfind("\xEF\xBB\xBF", 0) == 0;
    const bool bomLe = bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0xff && static_cast<unsigned char>(bytes[1]) == 0xfe;
    const bool bomBe = bytes.size() >= 2 && static_cast<unsigned char>(bytes[0]) == 0xfe && static_cast<unsigned char>(bytes[1]) == 0xff;
    switch (requested) {
    case SourceTextEncoding::Bytes: return asBytes("Shown as bytes by request.");
    case SourceTextEncoding::Utf8: result.bom = bom8; return finish(SourceTextEncoding::Utf8, decodeUtf8(bytes, text), true);
    case SourceTextEncoding::Utf16Le:
    case SourceTextEncoding::Utf16Be: {
        const bool big = requested == SourceTextEncoding::Utf16Be;
        result.bom = big ? bomBe : bomLe;
        return finish(requested, decodeUtf16(bytes.substr(result.bom ? 2 : 0), big, text), false);
    }
    case SourceTextEncoding::Windows1252: {
        const bool ascii = std::all_of(bytes.begin(), bytes.end(), [](char c) { return static_cast<unsigned char>(c) < 0x80; });
        return finish(SourceTextEncoding::Windows1252, decodeWindows1252(bytes, text), ascii);
    }
    case SourceTextEncoding::Auto: break;
    }
    // A byte-order mark is explicit evidence of text and of its encoding.
    if (bom8) { result.bom = true; return finish(SourceTextEncoding::Utf8, decodeUtf8(bytes, text), true); }
    if (bomLe || bomBe) {
        const auto stats = decodeUtf16(bytes.substr(2), bomBe, text);
        // FF FE also begins UTF-32LE and some binaries; NUL-dense units are not UTF-16 text.
        if (!controlHeavy(stats, (bytes.size() - 2) / 2)) {
            result.bom = true;
            return finish(bomBe ? SourceTextEncoding::Utf16Be : SourceTextEncoding::Utf16Le, stats, false);
        }
        return asBytes("A UTF-16 byte-order mark is followed by NUL/control-dense data; content is not UTF-16 text.");
    }
    if (forcedBinaryFormat(result.format)) return asBytes("Recognised from its file header.");
    if (const int lane = utf16Lane(bytes)) {
        const auto stats = decodeUtf16(bytes, lane == 2, text);
        if (!controlHeavy(stats, bytes.size() / 2) && stats.replaced * 100 <= bytes.size() / 2) {
            result.heuristic = true;
            return finish(lane == 2 ? SourceTextEncoding::Utf16Be : SourceTextEncoding::Utf16Le, stats, false);
        }
    }
    const auto stats = decodeUtf8(bytes, text);
    if (controlHeavy(stats, bytes.size())) {
        char reason[160];
        std::snprintf(reason, sizeof(reason), "%llu NUL and %llu control byte(s) in %llu bytes; content is not text.",
                      static_cast<unsigned long long>(stats.nul), static_cast<unsigned long long>(stats.controls),
                      static_cast<unsigned long long>(bytes.size()));
        return asBytes(reason);
    }
    if (!stats.replaced) return finish(SourceTextEncoding::Utf8, stats, true);
    if (!preferUtf8 && !stats.multibyte) {
        result.heuristic = true;
        return finish(SourceTextEncoding::Windows1252, decodeWindows1252(bytes, text), false);
    }
    return finish(SourceTextEncoding::Utf8, stats, true);
}

std::string DescribeSourceDecoding(const SourceDecoding& d) {
    if (d.encoding == SourceTextEncoding::Bytes)
        return (d.format.empty() ? std::string("Binary content") : d.format) + " - shown as bytes. " + d.reason;
    std::string out;
    const bool plain = d.encoding == SourceTextEncoding::Utf8 && d.exact && !d.bom && !d.requested;
    if (plain && !d.controls && !d.nulBytes) return {};
    out = std::string("Decoded as ") + SourceTextEncodingName(d.encoding);
    if (d.bom) out += " (byte-order mark)";
    if (d.requested) out += " by request";
    else if (d.heuristic) out += " (detected from content; choose another encoding if it looks wrong)";
    out += '.';
    if (d.replaced) {
        out += ' ' + std::to_string(d.replaced) + " invalid sequence(s) are shown as U+FFFD";
        out += d.encoding == SourceTextEncoding::Utf8 ? ", as Node/Electron decode them." : ".";
    }
    if (!d.exact) out += " Offsets refer to the decoded UTF-8 text, not stored bytes.";
    if (d.nulBytes || d.controls)
        out += ' ' + std::to_string(d.nulBytes) + " NUL and " + std::to_string(d.controls) + " other control character(s) are present.";
    return out;
}

SourceStringsResult ExtractSourceStrings(std::string_view bytes, size_t minLength, size_t maxStrings, const SourceCancel& cancel) {
    SourceStringsResult result;
    minLength = (std::max<size_t>)(minLength, 2);
    auto printable = [](unsigned char c) { return (c >= 0x20 && c < 0x7f) || c == '\t'; };
    auto capped = [](std::string text) {
        if (text.size() > 512) {
            size_t cut = 512;
            while (cut && (static_cast<unsigned char>(text[cut]) & 0xc0) == 0x80) --cut;
            text.resize(cut);
        }
        return text;
    };
    std::vector<SourceString> narrow, wide;
    for (size_t i = 0; i < bytes.size();) {
        if ((i & 0xffff) == 0 && cancelled(cancel)) return {};
        const size_t start = i;
        size_t chars = 0;
        while (i < bytes.size()) {
            const auto c = static_cast<unsigned char>(bytes[i]);
            if (printable(c)) { ++i; ++chars; continue; }
            // Accept well-formed UTF-8 multibyte characters inside a string.
            const size_t length = utf8Sequence(bytes, i);
            if (length < 2) break;
            i += length;
            ++chars;
        }
        if (chars >= minLength) {
            if (narrow.size() + wide.size() >= maxStrings) { result.truncated = true; break; }
            narrow.push_back({start, static_cast<uint32_t>(i - start), false, capped(std::string(bytes.substr(start, i - start)))});
        }
        if (i == start) ++i;
    }
    for (size_t i = 0; i + 1 < bytes.size() && !result.truncated;) {
        if ((i & 0xffff) == 0 && cancelled(cancel)) return {};
        if (!printable(static_cast<unsigned char>(bytes[i])) || bytes[i + 1] != '\0') { ++i; continue; }
        const size_t start = i;
        std::string text;
        while (i + 1 < bytes.size() && printable(static_cast<unsigned char>(bytes[i])) && bytes[i + 1] == '\0') {
            if (text.size() < 512) text.push_back(bytes[i]);
            i += 2;
        }
        if ((i - start) / 2 >= minLength) {
            if (narrow.size() + wide.size() >= maxStrings) { result.truncated = true; break; }
            wide.push_back({start, static_cast<uint32_t>(i - start), true, std::move(text)});
        }
    }
    result.strings.reserve(narrow.size() + wide.size());
    std::merge(narrow.begin(), narrow.end(), wide.begin(), wide.end(), std::back_inserter(result.strings),
               [](const SourceString& a, const SourceString& b) { return a.offset < b.offset; });
    return result;
}

SourceSearchResult SearchSourcePackage(const SourcePackage& package, const std::vector<std::string>& needles,
                                       const SourceSearchOptions& options, const SourceCancel& cancel) {
    SourceSearchResult result;
    result.needleHits.assign(needles.size(), 0);
    auto fold = [&](std::string text) {
        if (!options.caseSensitive) for (char& c : text) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        return text;
    };
    std::vector<std::string> folded;
    folded.reserve(needles.size());
    for (const auto& needle : needles) folded.push_back(fold(needle));
    std::vector<size_t> kept(needles.size(), 0);
    for (size_t index = 0; index < package.entries.size(); ++index) {
        if (cancelled(cancel)) { result.cancelled = true; return result; }
        if (options.scannedEntries) options.scannedEntries->store(index);
        const auto& entry = package.entries[index];
        if (!entry.readable || entry.link || entry.size > kSourceTextLimit) { ++result.entriesSkipped; continue; }
        const auto read = ReadSourceEntry(package, index, cancel);
        if (read.cancelled || cancelled(cancel)) { result.cancelled = true; return result; }
        if (!read.ok() || read.binary()) { ++result.entriesSkipped; continue; }
        ++result.entriesSearched;
        const bool javaScript = entry.kind == SourceEntryKind::JavaScript;
        const std::string haystack = fold(read.text);
        const std::string& text = read.text;
        std::vector<SourceSearchHit> local;
        for (size_t n = 0; n < folded.size(); ++n) {
            const auto& needle = folded[n];
            if (needle.empty()) continue;
            size_t perEntry = 0, cursor = 0;
            uint32_t line = 1;
            for (size_t pos = haystack.find(needle); pos != std::string::npos; pos = haystack.find(needle, pos + needle.size())) {
                if ((result.needleHits[n] & 1023) == 0 && cancelled(cancel)) { result.cancelled = true; return result; }
                ++result.needleHits[n];
                if (perEntry >= options.maxHitsPerEntry || kept[n] >= options.maxHitsPerNeedle ||
                    result.hits.size() + local.size() >= options.maxHits) {
                    result.truncated = true;
                    continue;
                }
                for (; cursor < pos; ++cursor) {
                    const char c = text[cursor];
                    if (c == '\n' || (c == '\r' && (cursor + 1 >= text.size() || text[cursor + 1] != '\n'))) ++line;
                    else if (javaScript && c == '\xe2' && cursor + 2 < text.size() && text[cursor + 1] == '\x80' &&
                             (text[cursor + 2] == '\xa8' || text[cursor + 2] == '\xa9')) ++line;
                }
                size_t lineStart = pos, lineEnd = pos;
                const size_t back = options.previewBytes / 3;
                while (lineStart > 0 && pos - lineStart < back && text[lineStart - 1] != '\n' && text[lineStart - 1] != '\r') --lineStart;
                while (lineEnd < text.size() && lineEnd - lineStart < options.previewBytes && text[lineEnd] != '\n' && text[lineEnd] != '\r') ++lineEnd;
                while (lineStart < pos && (static_cast<unsigned char>(text[lineStart]) & 0xc0) == 0x80) ++lineStart;
                while (lineEnd > pos && lineEnd < text.size() && (static_cast<unsigned char>(text[lineEnd]) & 0xc0) == 0x80) --lineEnd;
                SourceSearchHit hit;
                hit.entry = index; hit.needle = n; hit.offset = pos; hit.line = line;
                const bool clippedStart = lineStart > 0 && text[lineStart - 1] != '\n' && text[lineStart - 1] != '\r';
                const bool clippedEnd = lineEnd < text.size() && text[lineEnd] != '\n' && text[lineEnd] != '\r';
                if (clippedStart) hit.preview = "...";
                for (size_t k = lineStart; k < lineEnd; ++k) {
                    const auto c = static_cast<unsigned char>(text[k]);
                    hit.preview.push_back(c < 0x20 || c == 0x7f ? ' ' : static_cast<char>(c));
                }
                if (clippedEnd) hit.preview += "...";
                local.push_back(std::move(hit));
                ++perEntry;
                ++kept[n];
            }
        }
        std::sort(local.begin(), local.end(), [](const SourceSearchHit& a, const SourceSearchHit& b) {
            return a.offset != b.offset ? a.offset < b.offset : a.needle < b.needle;
        });
        for (auto& hit : local) result.hits.push_back(std::move(hit));
    }
    if (options.scannedEntries) options.scannedEntries->store(package.entries.size());
    return result;
}

std::string SourceEntryDiskPath(const SourcePackage& package, size_t index) {
    try {
        if (!package.ok() || index >= package.entries.size()) return {};
        const auto& entry = package.entries[index];
        if (entry.link) return {};
        fs::path path;
        if (package.kind == SourcePackageKind::Asar) {
            if (!entry.unpacked || package.unpackedPath.empty()) return {};
            if (!confinedPath(fromUtf8(package.unpackedPath), entry.path, path)) return {};
        } else if (!confinedPath(fromUtf8(package.rootPath), entry.path, path)) return {};
        return nativeUtf8(path);
    } catch (...) {
        return {};
    }
}

SourcePackage LoadSourcePackage(const std::string& input, const SourceCancel& cancel) {
    SourcePackage result;
    try {
        if (cancelled(cancel)) { result.cancelled = true; return result; }
        if (input.empty() || input.find('\0') != std::string::npos || !validText(input)) { result.error = "Invalid source path."; return result; }
        std::error_code error;
        fs::path selected = fs::canonical(fromUtf8(input), error);
        if (error) { result.error = "Source path is unavailable: " + error.message(); return result; }
        const bool directory = fs::is_directory(selected, error);
        if (error) { result.error = error.message(); return result; }
        const std::string extension = lower(utf8(selected.extension()));
        if (directory || extension == ".exe") {
            const auto root = directory ? selected : selected.parent_path();
            // Windows/Linux Electron layouts, then a macOS .app bundle directory.
            for (const std::string candidate : {"resources/app.asar", "resources/app/package.json", "app.asar",
                                                "Contents/Resources/app.asar", "Contents/Resources/app/package.json"}) {
                fs::path sidecar;
                if (confinedPath(root, candidate, sidecar) && fs::is_regular_file(sidecar, error) && !error) {
                    selected = sidecar; break;
                }
                error.clear();
            }
            if (extension == ".exe" && lower(utf8(selected.extension())) == ".exe") {
                result.error = "No sibling resources/app.asar or resources/app/package.json was found."; return result;
            }
        }
        if (lower(utf8(selected.filename())) == "package.json") selected = selected.parent_path();
        result.path = utf8(selected);
        result.name = utf8(selected.filename());
        if (fs::is_directory(selected, error)) {
            result.rootPath = result.path;
            enumerateDirectory(result, selected, cancel);
        } else if (lower(utf8(selected.extension())) == ".asar") {
            result.rootPath = utf8(selected.parent_path());
            loadAsar(result, selected, cancel);
        } else {
            // Any explicitly chosen ordinary file is inspected; its content decides
            // between decoded text and a byte view.
            result.kind = SourcePackageKind::Standalone;
            result.rootPath = utf8(selected.parent_path());
            SourceFile file(selected);
            if (!file.error.empty()) { result.error = file.error; return result; }
            result.fileSize = file.size; result.fileStamp = file.stamp; result.fileIdentity = file.identity;
            SourceEntry entry;
            entry.path = utf8(selected.filename()); entry.size = file.size; entry.fileStamp = file.stamp; entry.fileIdentity = file.identity;
            entry.kind = entryKind(entry.path); readability(entry);
            result.entryPath = entry.path;
            result.entries.push_back(std::move(entry));
        }
        if (!result.ok()) { result.entries.clear(); return result; }
        std::sort(result.entries.begin(), result.entries.end(), [](const SourceEntry& a, const SourceEntry& b) { return a.path < b.path; });
        if (result.kind != SourcePackageKind::Standalone) manifest(result, cancel);
        if (cancelled(cancel)) { result.cancelled = true; result.entries.clear(); }
    } catch (const std::exception& error) {
        result.error = std::string("Source inspection failed: ") + error.what();
        result.entries.clear();
    }
    return result;
}

SourceEntryRead ReadSourceEntry(const SourcePackage& package, size_t index, const SourceCancel& cancel,
                                const SourceReadOptions& options) {
    SourceEntryRead result;
    try {
        if (cancelled(cancel)) { result.cancelled = true; return result; }
        if (!package.ok() || index >= package.entries.size()) { result.error = "No valid source entry is selected."; return result; }
        const auto& entry = package.entries[index];
        if (!entry.readable || entry.link || entry.size > kSourceTextLimit) {
            result.error = entry.limitation.empty() ? "Source entry is not readable." : entry.limitation; return result;
        }
        const bool sidecar = package.kind == SourcePackageKind::Asar && entry.unpacked;
        const bool archive = package.kind == SourcePackageKind::Asar && !entry.unpacked;
        fs::path path;
        if (archive) path = fromUtf8(package.path);
        else if (sidecar) {
            if (package.unpackedPath.empty() || !confinedPath(fromUtf8(package.unpackedPath), entry.path, path)) {
                result.error = "Unpacked sidecar is no longer confined to the archive's .unpacked directory, or is a link."; return result;
            }
        } else if (!confinedPath(fromUtf8(package.rootPath), entry.path, path)) {
            result.error = "Source path is no longer confined to its package, or is a link."; return result;
        }
        SourceFile file(path);
        if (!sameFile(file, archive ? package.fileSize : entry.size, archive ? package.fileStamp : entry.fileStamp,
                       archive ? package.fileIdentity : entry.fileIdentity)) {
            result.error = file.error.empty() ? "Source file changed since inspection; reopen the package." : file.error; return result;
        }
        std::string stored;
        if (!file.read(archive ? entry.offset : 0, static_cast<size_t>(entry.size), stored, cancel)) {
            result.cancelled = cancelled(cancel);
            result.error = file.error.empty() && !result.cancelled ? "Source read failed." : file.error;
            return result;
        }
        if (cancelled(cancel)) { result.cancelled = true; return result; }
        // Scripts and JSON are decoded as their runtime does (UTF-8, U+FFFD for
        // invalid sequences); legacy markup/text may fall back to Windows-1252.
        const bool runtimeUtf8 = entry.kind == SourceEntryKind::JavaScript || entry.kind == SourceEntryKind::TypeScript ||
                                 entry.kind == SourceEntryKind::Json;
        result.decoding = DecodeSourceBytes(stored, result.text, options.encoding, runtimeUtf8);
        if (result.binary()) result.bytes = std::move(stored);
    } catch (const std::exception& error) {
        result.error = std::string("Source read failed: ") + error.what(); result.text.clear(); result.bytes.clear();
    }
    return result;
}

namespace {
// FIPS 180-4 SHA-256, streaming. ASAR integrity metadata is lowercase hex.
class Sha256 {
public:
    void update(const void* data, size_t size) {
        auto* p = static_cast<const unsigned char*>(data);
        length_ += size;
        while (size) {
            const size_t take = (std::min)(size, size_t(64) - used_);
            std::memcpy(buffer_ + used_, p, take);
            used_ += take; p += take; size -= take;
            if (used_ == 64) { block(buffer_); used_ = 0; }
        }
    }
    std::string hex() {
        const uint64_t bits = length_ * 8;
        const unsigned char one = 0x80, zero = 0;
        update(&one, 1);
        while (used_ != 56) update(&zero, 1);
        unsigned char tail[8];
        for (int i = 0; i < 8; ++i) tail[i] = static_cast<unsigned char>(bits >> (56 - 8 * i));
        update(tail, 8);
        static const char digits[] = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (const uint32_t v : state_) for (int shift = 28; shift >= 0; shift -= 4) out.push_back(digits[(v >> shift) & 15]);
        return out;
    }
private:
    static uint32_t rotr(uint32_t v, int n) { return (v >> n) | (v << (32 - n)); }
    void block(const unsigned char* p) {
        static constexpr uint32_t k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t(p[4 * i]) << 24) | (uint32_t(p[4 * i + 1]) << 16) | (uint32_t(p[4 * i + 2]) << 8) | p[4 * i + 3];
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3], e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
            const uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }
    std::array<uint32_t, 8> state_ = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    unsigned char buffer_[64]{};
    size_t used_ = 0;
    uint64_t length_ = 0;
};

uint32_t decodeCodePoint(std::string_view text, size_t i, size_t length) {
    const auto c = static_cast<unsigned char>(text[i]);
    if (length == 1) return c;
    uint32_t cp = c & (length == 2 ? 0x1f : length == 3 ? 0x0f : 0x07);
    for (size_t k = 1; k < length; ++k) cp = (cp << 6) | (static_cast<unsigned char>(text[i + k]) & 0x3f);
    return cp;
}
std::string utf16le(std::string_view text) {
    std::string out;
    for (size_t i = 0; i < text.size();) {
        const auto step = utf8Step(text, i);
        if (step <= 0) return {};
        uint32_t cp = decodeCodePoint(text, i, static_cast<size_t>(step));
        i += static_cast<size_t>(step);
        auto unit = [&](uint32_t u) { out.push_back(static_cast<char>(u & 0xff)); out.push_back(static_cast<char>(u >> 8)); };
        if (cp >= 0x10000) { cp -= 0x10000; unit(0xd800 + (cp >> 10)); unit(0xdc00 + (cp & 0x3ff)); }
        else unit(cp);
    }
    return out;
}
std::span<const uint8_t> byteSpan(std::string_view bytes) {
    return {reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()};
}
bool nativeFormat(const std::string& format) {
    return format.rfind("Windows PE", 0) == 0 || format == "ELF image" || format.rfind("Mach-O", 0) == 0;
}
bool nativeExtension(const std::string& path) {
    const auto dot = path.rfind('.');
    const auto ext = dot == std::string::npos ? std::string{} : lower(path.substr(dot));
    return ext == ".node" || ext == ".dll" || ext == ".so" || ext == ".dylib" || ext == ".exe";
}
std::string changedSinceInspection(const SourceFile& file) {
    return file.error.empty() ? "The file changed since it was inspected; reload the package before saving." : file.error;
}
bool streamCopy(SourceFile& file, uint64_t offset, uint64_t length, ArtifactOutput& out, std::string& error,
                const SourceCancel& cancel) {
    std::string chunk;
    while (length) {
        if (cancelled(cancel)) { error = "Save cancelled."; return false; }
        const size_t take = static_cast<size_t>((std::min<uint64_t>)(length, 1u << 20));
        if (!file.read(offset, take, chunk, cancel)) { error = file.error.empty() ? "Read failed while saving." : file.error; return false; }
        if (!out.write(byteSpan(chunk))) { error = out.error(); return false; }
        offset += take;
        length -= take;
    }
    return true;
}
fs::path backupPath(const fs::path& path) {
    fs::path backup = path;
    backup += ".disasm-backup";
    return backup;
}
// The first save keeps the inspected original; later saves never replace it.
bool keepOriginal(const fs::path& path, uint64_t size, uint64_t stamp, uint64_t identity, SourceSaveResult& result,
                  const SourceCancel& cancel) {
    const auto backup = backupPath(path);
    std::error_code error;
    if (fs::exists(backup, error)) { result.keptBackups.push_back(nativeUtf8(backup)); return true; }
    const auto written = WriteArtifact(backup, [&](ArtifactOutput& out, std::string& message) {
        SourceFile file(path);
        if (!sameFile(file, size, stamp, identity)) { message = changedSinceInspection(file); return false; }
        return streamCopy(file, 0, size, out, message, cancel);
    }, false);
    if (!written.success) { result.error = "Could not create the backup " + nativeUtf8(backup) + ": " + written.error; return false; }
    result.backups.push_back(nativeUtf8(backup));
    return true;
}
// ASAR integrity as written by @electron/asar: whole-file hash plus one hash per
// block, including the final (possibly empty) block. An archive written with
// the other convention keeps it.
bool recomputeIntegrity(json::Value& integrity, uint64_t oldSize, std::string_view bytes, std::string& error) {
    if (!integrity.isObj() || integrity.getStr("algorithm") != "SHA256") {
        error = "The entry's integrity metadata uses an unsupported algorithm; it cannot be updated."; return false;
    }
    uint64_t blockSize = 4u * 1024u * 1024u;
    if (const auto* declared = integrity.find("blockSize")) {
        if (!byteSize(declared, blockSize) || !blockSize || blockSize > (1ull << 30)) {
            error = "The entry's integrity block size is invalid."; return false;
        }
    }
    bool trailing = true;
    if (const auto* blocks = integrity.find("blocks"); blocks && blocks->isArr()) {
        const uint64_t withTrailing = oldSize / blockSize + 1;
        const uint64_t exact = oldSize / blockSize + (oldSize % blockSize ? 1 : 0);
        if (blocks->arr.size() == exact && exact != withTrailing) trailing = false;
    }
    integrity.set("hash", json::Value::Str(SourceSha256(bytes)));
    json::Value blocks = json::Value::Arr();
    size_t position = 0;
    for (; bytes.size() - position >= blockSize; position += static_cast<size_t>(blockSize))
        blocks.push(json::Value::Str(SourceSha256(bytes.substr(position, static_cast<size_t>(blockSize)))));
    if (trailing || position < bytes.size()) blocks.push(json::Value::Str(SourceSha256(bytes.substr(position))));
    integrity.set("blocks", std::move(blocks));
    return true;
}
// One rewrite of an archive header (and, for packed entries, its data). Planned
// from the bytes on disk each time so the installed archive reflects exactly
// the verified file.
struct AsarPlan {
    std::string text;
    std::string oldHash, newHash;
    uint64_t dataBase = 0, relativeStart = 0, relativeEnd = 0;
    bool changed = false, integrity = false;
    bool append = false; // The edit is stored after the existing data.
};
bool planAsar(SourceFile& file, const SourceEntry& entry, std::string_view bytes, bool replaceData, AsarPlan& plan,
              std::string& error, const SourceCancel& cancel) {
    AsarHeader header;
    if (!readAsarHeader(file, header, error, cancel)) return false;
    plan.dataBase = 8ull + header.headerSize;
    json::Value* node = header.root.find("files");
    json::Value* files = node;
    size_t begin = 0;
    while (node) {
        const size_t end = entry.path.find('/', begin);
        const std::string part = entry.path.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
        node = files && files->isObj() ? files->find(part) : nullptr;
        if (end == std::string::npos) break;
        files = node && node->isObj() ? node->find("files") : nullptr;
        begin = end + 1;
    }
    uint64_t size = 0, relative = 0;
    if (!node || !node->isObj() || node->find("files") || node->find("link") || !byteSize(node->find("size"), size) ||
        size != entry.size ||
        (replaceData && (!decimal(node->find("offset"), relative) || plan.dataBase + relative != entry.offset))) {
        error = "The archive header no longer matches the inspected entry; reload the package."; return false;
    }
    plan.relativeStart = relative;
    plan.relativeEnd = relative + size;
    if (json::Value* integrity = node->find("integrity")) {
        if (!recomputeIntegrity(*integrity, size, bytes, error)) return false;
        plan.integrity = true;
    }
    node->set("size", json::Value::Num(static_cast<double>(bytes.size())));
    if (replaceData) {
        // Every other packed file, visited with a mutable offset.
        auto each = [&](auto&& visit) {
            std::function<bool(json::Value&)> walk = [&](json::Value& directory) -> bool {
                for (auto& member : directory.obj) {
                    json::Value& child = member.second;
                    if (&child == node || !child.isObj()) continue;
                    if (json::Value* nested = child.find("files")) { if (!walk(*nested)) return false; continue; }
                    json::Value* offset = child.find("offset");
                    if (!offset) continue;
                    uint64_t start = 0, length = 0;
                    if (!decimal(offset, start) || !byteSize(child.find("size"), length)) { error = "An archive entry has an invalid range."; return false; }
                    visit(*offset, start, length);
                }
                return true;
            };
            return walk(*header.root.find("files"));
        };
        bool shared = false;
        if (!each([&](json::Value&, uint64_t start, uint64_t length) {
                shared |= start < plan.relativeEnd && start + length > plan.relativeStart;
            })) return false;
        if (shared) {
            // Another entry reads these bytes (ASAR may store identical files
            // once). Keep them for it and append the edit after the data.
            plan.append = true;
            node->set("offset", json::Value::Str(std::to_string(file.size - plan.dataBase)));
        } else if (bytes.size() != size) {
            // Later packed files move by the size change.
            if (!each([&](json::Value& offset, uint64_t start, uint64_t) {
                    if (start >= plan.relativeEnd) offset = json::Value::Str(std::to_string(start - size + bytes.size()));
                })) return false;
        }
    }
    plan.text = json::Dump(header.root, false);
    if (plan.text.size() > kHeaderLimit - 8) { error = "The rewritten archive header exceeds the 8 MiB limit."; return false; }
    plan.oldHash = SourceSha256(header.text);
    plan.newHash = SourceSha256(plan.text);
    plan.changed = replaceData || plan.integrity || bytes.size() != size;
    return true;
}
bool rewriteAsar(const SourcePackage& package, const SourceEntry& entry, std::string_view bytes, bool replaceData,
                 SourceSaveResult& result, const SourceCancel& cancel) {
    const fs::path archive = fromUtf8(package.path);
    AsarPlan plan;
    {
        SourceFile file(archive);
        if (!sameFile(file, package.fileSize, package.fileStamp, package.fileIdentity)) { result.error = changedSinceInspection(file); return false; }
        if (!planAsar(file, entry, bytes, replaceData, plan, result.error, cancel)) return false;
    }
    if (!plan.changed) return true;
    if (!keepOriginal(archive, package.fileSize, package.fileStamp, package.fileIdentity, result, cancel)) return false;
    const auto written = WriteArtifact(archive, [&](ArtifactOutput& out, std::string& message) {
        // The read handle closes when this producer returns, before installation.
        SourceFile file(archive);
        if (!sameFile(file, package.fileSize, package.fileStamp, package.fileIdentity)) { message = changedSinceInspection(file); return false; }
        if (!planAsar(file, entry, bytes, replaceData, plan, message, cancel)) return false;
        const uint32_t padded = static_cast<uint32_t>((plan.text.size() + 3) & ~size_t(3));
        const uint32_t headerSize = 8 + padded;
        std::string head;
        auto put = [&](uint32_t v) { for (int i = 0; i < 4; ++i) head.push_back(static_cast<char>((v >> (8 * i)) & 0xff)); };
        put(4); put(headerSize); put(headerSize - 4); put(static_cast<uint32_t>(plan.text.size()));
        head += plan.text;
        head.append(padded - plan.text.size(), '\0');
        if (!out.write(byteSpan(head))) { message = out.error(); return false; }
        if (!replaceData || plan.append) {
            if (!streamCopy(file, plan.dataBase, file.size - plan.dataBase, out, message, cancel)) return false;
            if (plan.append && !out.write(byteSpan(bytes))) { message = out.error(); return false; }
            return true;
        }
        if (!streamCopy(file, plan.dataBase, plan.relativeStart, out, message, cancel)) return false;
        if (!out.write(byteSpan(bytes))) { message = out.error(); return false; }
        const uint64_t tail = plan.dataBase + plan.relativeEnd;
        return streamCopy(file, tail, file.size - tail, out, message, cancel);
    }, true);
    if (!written.success) { result.error = "The archive was not changed: " + written.error; return false; }
    result.archivePath = nativeUtf8(archive);
    result.oldHeaderSha256 = plan.oldHash;
    result.newHeaderSha256 = plan.newHash;
    result.integrityUpdated = plan.integrity;
    result.bytesWritten = written.bytes;
    return true;
}
} // namespace

std::string SourceSha256(std::string_view bytes) {
    Sha256 hash;
    hash.update(bytes.data(), bytes.size());
    return hash.hex();
}

NativeStringSearch FindNativeString(std::string_view bytes, std::string_view needle, size_t maxHits, const SourceCancel& cancel) {
    NativeStringSearch out;
    if (needle.empty() || needle.size() > 1024 || !maxHits) return out;
    std::vector<NativeStringHit> whole, partial;
    auto scan = [&](std::string_view pattern, bool wide) {
        if (pattern.empty() || pattern.size() > bytes.size()) return;
        const size_t unit = wide ? 2 : 1;
        const std::boyer_moore_horspool_searcher searcher(pattern.begin(), pattern.end());
        auto cursor = bytes.begin();
        size_t found = 0;
        while (cursor != bytes.end()) {
            if ((found++ & 1023) == 0 && cancelled(cancel)) { out.cancelled = true; return; }
            const auto match = std::search(cursor, bytes.end(), searcher);
            if (match == bytes.end()) break;
            const size_t at = static_cast<size_t>(match - bytes.begin());
            const size_t end = at + pattern.size();
            auto nul = [&](size_t i) { return bytes.substr(i, unit).find_first_not_of('\0') == std::string_view::npos; };
            const bool complete = (at == 0 || (at >= unit && nul(at - unit))) && (end == bytes.size() || (end + unit <= bytes.size() && nul(end)));
            ++out.total;
            auto& list = complete ? whole : partial;
            if (list.size() < maxHits) list.push_back({at, wide, complete});
            cursor = match + 1;
        }
    };
    out.pattern = std::string(needle);
    out.widePattern = utf16le(needle);
    scan(out.pattern, false);
    if (!out.cancelled) scan(out.widePattern, true);
    auto byOffset = [](const NativeStringHit& a, const NativeStringHit& b) { return a.offset < b.offset; };
    std::sort(whole.begin(), whole.end(), byOffset);
    std::sort(partial.begin(), partial.end(), byOffset);
    out.hits = std::move(whole);
    for (auto& hit : partial) { if (out.hits.size() >= maxHits) break; out.hits.push_back(hit); }
    out.truncated = out.total > out.hits.size();
    return out;
}

SourceNativeSearch SearchSourceNativeModules(const SourcePackage& package, std::string_view needle, size_t maxHitsPerModule,
                                             const SourceCancel& cancel) {
    SourceNativeSearch out;
    constexpr uint64_t moduleLimit = 512ull * 1024 * 1024;
    try {
        if (!package.ok()) return out;
        for (size_t index = 0; index < package.entries.size(); ++index) {
            if (cancelled(cancel)) { out.cancelled = true; return out; }
            const auto& entry = package.entries[index];
            if (entry.link || entry.kind != SourceEntryKind::Other || entry.size < 64) continue;
            if (package.kind == SourcePackageKind::Asar && !entry.unpacked) {
                out.archivedModules += nativeExtension(entry.path);
                continue;
            }
            const auto disk = SourceEntryDiskPath(package, index);
            if (disk.empty() || (!entry.fileStamp && !entry.fileIdentity)) continue;
            SourceFile file(fromUtf8(disk));
            if (!sameFile(file, entry.size, entry.fileStamp, entry.fileIdentity)) {
                if (nativeExtension(entry.path)) out.modules.push_back({index, disk, {}, {}, changedSinceInspection(file)});
                continue;
            }
            std::string head;
            if (!file.read(0, static_cast<size_t>((std::min<uint64_t>)(entry.size, 4096)), head, cancel)) continue;
            const auto format = IdentifySourceBinary(head);
            if (!nativeFormat(format)) continue;
            if (entry.size > moduleLimit) { ++out.oversizedModules; continue; }
            std::string bytes;
            if (!file.read(0, static_cast<size_t>(entry.size), bytes, cancel)) {
                if (cancelled(cancel)) { out.cancelled = true; return out; }
                out.modules.push_back({index, disk, format, {}, file.error});
                continue;
            }
            SourceNativeModuleHits module{index, disk, format, FindNativeString(bytes, needle, maxHitsPerModule, cancel), {}};
            if (module.search.cancelled) { out.cancelled = true; return out; }
            out.modules.push_back(std::move(module));
        }
    } catch (const std::exception& error) {
        out.modules.push_back({0, {}, {}, {}, std::string("Native module search failed: ") + error.what()});
    }
    return out;
}

bool SourceDecodingLossless(const SourceDecoding& decoding) {
    switch (decoding.encoding) {
    case SourceTextEncoding::Utf8:
    case SourceTextEncoding::Utf16Le:
    case SourceTextEncoding::Utf16Be: return decoding.replaced == 0;
    case SourceTextEncoding::Windows1252: return true; // Every byte maps to a distinct code point.
    default: return false;
    }
}

SourceEncodeResult EncodeSourceText(std::string_view text, const SourceDecoding& decoding, bool allowLossy) {
    SourceEncodeResult result;
    if (decoding.encoding == SourceTextEncoding::Bytes || decoding.encoding == SourceTextEncoding::Auto) {
        result.error = "Byte views cannot be saved as text."; return result;
    }
    if (!SourceDecodingLossless(decoding) && !allowLossy) {
        result.error = std::to_string(decoding.replaced) + " invalid sequence(s) were shown as U+FFFD; saving would replace those stored bytes.";
        return result;
    }
    const bool big = decoding.encoding == SourceTextEncoding::Utf16Be;
    if (decoding.bom && (decoding.encoding == SourceTextEncoding::Utf16Le || big) && text.rfind("\xEF\xBB\xBF", 0) != 0)
        result.bytes = big ? std::string("\xFE\xFF", 2) : std::string("\xFF\xFE", 2);
    uint32_t line = 1;
    for (size_t i = 0; i < text.size();) {
        const auto step = utf8Step(text, i);
        if (step <= 0) { result.bytes.clear(); result.error = "The edited text is not valid UTF-8."; return result; }
        const size_t length = static_cast<size_t>(step);
        uint32_t cp = decodeCodePoint(text, i, length);
        if (cp == '\n') ++line;
        switch (decoding.encoding) {
        case SourceTextEncoding::Utf8: result.bytes.append(text.data() + i, length); break;
        case SourceTextEncoding::Utf16Le:
        case SourceTextEncoding::Utf16Be: {
            auto unit = [&](uint32_t u) {
                const char hi = static_cast<char>(u >> 8), lo = static_cast<char>(u & 0xff);
                result.bytes.push_back(big ? hi : lo);
                result.bytes.push_back(big ? lo : hi);
            };
            if (cp >= 0x10000) { cp -= 0x10000; unit(0xd800 + (cp >> 10)); unit(0xdc00 + (cp & 0x3ff)); }
            else unit(cp);
            break;
        }
        case SourceTextEncoding::Windows1252: {
            if (cp < 0x80 || (cp >= 0xa0 && cp <= 0xff)) { result.bytes.push_back(static_cast<char>(cp)); break; }
            const auto found = std::find(kWindows1252High.begin(), kWindows1252High.end(), static_cast<uint16_t>(cp));
            if (cp > 0xffff || found == kWindows1252High.end()) {
                char message[128];
                std::snprintf(message, sizeof(message), "U+%04X on line %u cannot be written in Windows-1252.", cp, line);
                result.bytes.clear();
                result.error = message;
                return result;
            }
            result.bytes.push_back(static_cast<char>(0x80 + (found - kWindows1252High.begin())));
            break;
        }
        default: break;
        }
        i += length;
    }
    return result;
}

SourceSaveResult SaveSourceEntry(const SourcePackage& package, size_t index, std::string_view bytes, const SourceCancel& cancel) {
    SourceSaveResult result;
    try {
        if (!package.ok() || index >= package.entries.size()) { result.error = "No valid source entry is selected."; return result; }
        const auto& entry = package.entries[index];
        if (entry.link) { result.error = "Links are listed, not followed, so they cannot be edited."; return result; }
        if (bytes.size() > kSourceTextLimit) { result.error = "The edited file exceeds the 16 MiB limit."; return result; }
        if (package.kind == SourcePackageKind::Asar && !entry.unpacked) {
            if (rewriteAsar(package, entry, bytes, true, result, cancel)) result.path = result.archivePath;
            return result;
        }
        const bool sidecar = package.kind == SourcePackageKind::Asar;
        fs::path path;
        if (sidecar ? package.unpackedPath.empty() || !confinedPath(fromUtf8(package.unpackedPath), entry.path, path)
                    : !confinedPath(fromUtf8(package.rootPath), entry.path, path)) {
            result.error = "The file is no longer confined to its package, or is a link."; return result;
        }
        if (!keepOriginal(path, entry.size, entry.fileStamp, entry.fileIdentity, result, cancel)) return result;
        const auto written = WriteArtifact(path, [&](ArtifactOutput& out, std::string& message) {
            {
                SourceFile file(path);
                if (!sameFile(file, entry.size, entry.fileStamp, entry.fileIdentity)) { message = changedSinceInspection(file); return false; }
            }
            if (!out.write(byteSpan(bytes))) { message = out.error(); return false; }
            return true;
        }, true);
        if (!written.success) { result.error = "The file was not changed: " + written.error; return result; }
        result.path = nativeUtf8(path);
        result.bytesWritten = written.bytes;
        if (sidecar) {
            SourceSaveResult header;
            if (!rewriteAsar(package, entry, bytes, false, header, cancel)) {
                result.error = "The sidecar was saved, but the archive header still records its old size or hash: " + header.error +
                    " Restore the sidecar from its backup, or reload and save again.";
                return result;
            }
            result.archivePath = header.archivePath;
            result.oldHeaderSha256 = header.oldHeaderSha256;
            result.newHeaderSha256 = header.newHeaderSha256;
            result.integrityUpdated = header.integrityUpdated;
            for (auto& backup : header.backups) result.backups.push_back(std::move(backup));
            for (auto& backup : header.keptBackups) result.keptBackups.push_back(std::move(backup));
        }
    } catch (const std::exception& error) {
        result.error = std::string("Save failed: ") + error.what();
    }
    return result;
}
} // namespace ds
