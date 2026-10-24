#include "JavaScriptPackage.h"
#include "Json.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <limits>
#include <set>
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
    const auto dot = name.rfind('.');
    const auto ext = dot == std::string::npos ? std::string{} : lower(name.substr(dot));
    if (ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".jsx") return SourceEntryKind::JavaScript;
    if (ext == ".ts" || ext == ".tsx") return SourceEntryKind::TypeScript;
    if (ext == ".json") return SourceEntryKind::Json;
    if (ext == ".html" || ext == ".htm") return SourceEntryKind::Html;
    if (ext == ".css") return SourceEntryKind::Css;
    return SourceEntryKind::Other;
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
    if (entry.link) entry.limitation = "Symbolic links are listed but not followed.";
    else if (entry.unpacked) entry.limitation = "Unpacked ASAR sidecars are listed but not read.";
    else if (entry.kind == SourceEntryKind::Other) entry.limitation = "Binary or unsupported source format.";
    else if (entry.size > kSourceTextLimit) entry.limitation = "Source exceeds the 16 MiB viewer limit; no text was truncated.";
    else entry.readable = true;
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
        package.entries.push_back(std::move(entry));
    }
    return true;
}
bool loadAsar(SourcePackage& package, const fs::path& path, const SourceCancel& cancel) {
    package.kind = SourcePackageKind::Asar;
    SourceFile file(path);
    if (!file.error.empty()) { package.error = file.error; return false; }
    package.fileSize = file.size; package.fileStamp = file.stamp; package.fileIdentity = file.identity;
    std::string first;
    if (!file.read(0, 16, first, cancel)) { package.error = file.error; package.cancelled = cancelled(cancel); return false; }
    const uint32_t sizePayload = u32(first.data());
    const uint32_t headerSize = u32(first.data() + 4);
    const uint32_t headerPayload = u32(first.data() + 8);
    const uint32_t textSize = u32(first.data() + 12);
    if (sizePayload != 4 || headerSize < 8 || headerSize > kHeaderLimit ||
        headerSize > file.size - 8 || headerPayload != headerSize - 4 ||
        textSize > headerSize - 8 || headerSize - 8 - textSize > 3 || (headerSize & 3)) {
        package.error = "Invalid or oversized ASAR Pickle header."; return false;
    }
    std::string text;
    if (!file.read(16, textSize, text, cancel)) { package.error = file.error; package.cancelled = cancelled(cancel); return false; }
    json::Value root;
    if (!validText(text) || !json::Parse(text, root, headerLimits()) || !root.isObj() || !uniqueKeys(root) || !root.find("files")) {
        package.error = "Invalid or over-limit ASAR JSON header."; return false;
    }
    if (!addArchiveTree(package, *root.find("files"), "", 8ull + headerSize, 0, false, cancel)) return false;
    package.warnings.push_back("Archive integrity hashes are not verified; displayed source is the file's stored text.");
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
    auto limits = headerLimits();
    limits.maxDepth = 32; limits.maxNodes = 20'000; limits.maxStringBytes = 1024 * 1024;
    json::Value value;
    if (!json::Parse(read.text, value, limits) || !value.isObj()) { package.warnings.push_back("package.json metadata is invalid or exceeds inspection limits."); return; }
    const std::string name = value.getStr("name");
    if (!name.empty() && name.size() <= 256 && validText(name)) package.name = name;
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
    return entryKind(path) != SourceEntryKind::Other || (dot != std::string::npos && lower(path.substr(dot)) == ".asar");
}
const char* SourceEntryKindName(SourceEntryKind kind) {
    switch (kind) {
    case SourceEntryKind::JavaScript: return "JavaScript";
    case SourceEntryKind::TypeScript: return "TypeScript";
    case SourceEntryKind::Json: return "JSON";
    case SourceEntryKind::Html: return "HTML";
    case SourceEntryKind::Css: return "CSS";
    default: return "Other";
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
            for (const std::string candidate : {"resources/app.asar", "resources/app/package.json", "app.asar"}) {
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
            result.kind = SourcePackageKind::Standalone;
            result.rootPath = utf8(selected.parent_path());
            if (entryKind(result.path) == SourceEntryKind::Other) { result.error = "Select JavaScript, TypeScript, JSON, HTML, CSS, an ASAR archive or an Electron application."; return result; }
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

SourceEntryRead ReadSourceEntry(const SourcePackage& package, size_t index, const SourceCancel& cancel) {
    SourceEntryRead result;
    try {
        if (cancelled(cancel)) { result.cancelled = true; return result; }
        if (!package.ok() || index >= package.entries.size()) { result.error = "No valid source entry is selected."; return result; }
        const auto& entry = package.entries[index];
        if (!entry.readable || entry.link || entry.unpacked || entry.size > kSourceTextLimit || entry.kind == SourceEntryKind::Other) {
            result.error = entry.limitation.empty() ? "Source entry is not readable." : entry.limitation; return result;
        }
        fs::path path;
        if (package.kind == SourcePackageKind::Asar) path = fromUtf8(package.path);
        else if (!confinedPath(fromUtf8(package.rootPath), entry.path, path)) {
            result.error = "Source path is no longer confined to its package, or is a link."; return result;
        }
        SourceFile file(path);
        const bool archive = package.kind == SourcePackageKind::Asar;
        if (!sameFile(file, archive ? package.fileSize : entry.size, archive ? package.fileStamp : entry.fileStamp,
                       archive ? package.fileIdentity : entry.fileIdentity)) {
            result.error = file.error.empty() ? "Source file changed since inspection; reopen the package." : file.error; return result;
        }
        if (!file.read(archive ? entry.offset : 0, static_cast<size_t>(entry.size), result.text, cancel)) {
            result.cancelled = cancelled(cancel);
            result.error = file.error.empty() && !result.cancelled ? "Source read failed." : file.error;
            return result;
        }
        if (cancelled(cancel)) { result.cancelled = true; result.text.clear(); return result; }
        if (!validText(result.text)) {
            result.text.clear(); result.error = "Source contains binary data or invalid UTF-8; it was not decoded or truncated.";
        }
    } catch (const std::exception& error) {
        result.error = std::string("Source read failed: ") + error.what(); result.text.clear();
    }
    return result;
}
} // namespace ds
