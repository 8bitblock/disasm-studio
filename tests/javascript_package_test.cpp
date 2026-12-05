#include "Core/JavaScriptPackage.h"
#include "Core/Json.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#endif

using namespace ds;
namespace fs = std::filesystem;
static int failures = 0;
#define CHECK(condition) do { if (!(condition)) { std::printf("FAIL line %d: %s\n", __LINE__, #condition); ++failures; } } while (false)

static std::string utf8(const fs::path& path) {
    const auto text = path.generic_u8string();
    return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}
static void write(const fs::path& path, const std::string& bytes) {
    fs::create_directories(path.parent_path());
    std::ofstream file(path, std::ios::binary);
    file.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    CHECK(bool(file));
}
static void put32(std::string& bytes, size_t offset, uint32_t value) {
    for (size_t i = 0; i < 4; ++i) bytes[offset + i] = static_cast<char>(value >> (i * 8));
}
static std::string archive(const std::string& header, const std::string& data = {}) {
    const size_t aligned = (header.size() + 3) & ~size_t(3);
    std::string bytes(16 + aligned, '\0');
    put32(bytes, 0, 4);
    put32(bytes, 4, static_cast<uint32_t>(aligned + 8));
    put32(bytes, 8, static_cast<uint32_t>(aligned + 4));
    put32(bytes, 12, static_cast<uint32_t>(header.size()));
    bytes.replace(16, header.size(), header);
    return bytes + data;
}
static std::string fakePe(bool dll) {
    std::string bytes(512, '\0');
    bytes[0] = 'M'; bytes[1] = 'Z';
    put32(bytes, 60, 128);
    bytes.replace(128, 4, std::string("PE\0\0", 4));
    if (dll) bytes[128 + 23] = 0x20; // IMAGE_FILE_DLL
    return bytes;
}
static std::string readFile(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}
// The JSON header of an ASAR file, parsed.
static json::Value asarHeader(const fs::path& path) {
    const auto bytes = readFile(path);
    json::Value value;
    if (bytes.size() < 16) return value;
    const uint32_t length = static_cast<unsigned char>(bytes[12]) | (static_cast<unsigned char>(bytes[13]) << 8) |
        (static_cast<unsigned char>(bytes[14]) << 16) | (uint32_t(static_cast<unsigned char>(bytes[15])) << 24);
    if (16 + uint64_t(length) <= bytes.size()) json::Parse(bytes.substr(16, length), value);
    return value;
}
static size_t indexOf(const SourcePackage& package, const std::string& name) {
    const auto found = std::find_if(package.entries.begin(), package.entries.end(), [&](const auto& entry) { return entry.path == name; });
    return static_cast<size_t>(found - package.entries.begin());
}
static json::Value fileEntry(size_t size, size_t offset) {
    auto value = json::Value::Obj();
    value.set("size", json::Value::Int(static_cast<long long>(size)));
    value.set("offset", json::Value::Str(std::to_string(offset)));
    return value;
}

#ifdef _WIN32
// Junction creation normally works without the symbolic-link privilege.
static bool junction(const fs::path& path, const fs::path& target) {
    fs::create_directories(path);
    const std::wstring actual = fs::canonical(target).wstring();
    const std::wstring substitute = L"\\??\\" + actual;
    const size_t substituteBytes = substitute.size() * sizeof(wchar_t);
    const size_t actualBytes = actual.size() * sizeof(wchar_t);
    std::vector<unsigned char> buffer(16 + substituteBytes + 2 + actualBytes + 2, 0);
    auto word = [&](size_t where, uint16_t value) { buffer[where] = static_cast<unsigned char>(value); buffer[where + 1] = static_cast<unsigned char>(value >> 8); };
    const uint32_t tag = IO_REPARSE_TAG_MOUNT_POINT;
    for (size_t i = 0; i < 4; ++i) buffer[i] = static_cast<unsigned char>(tag >> (i * 8));
    word(4, static_cast<uint16_t>(buffer.size() - 8));
    word(8, 0); word(10, static_cast<uint16_t>(substituteBytes));
    word(12, static_cast<uint16_t>(substituteBytes + 2)); word(14, static_cast<uint16_t>(actualBytes));
    std::copy_n(reinterpret_cast<const unsigned char*>(substitute.data()), substituteBytes, buffer.data() + 16);
    std::copy_n(reinterpret_cast<const unsigned char*>(actual.data()), actualBytes, buffer.data() + 16 + substituteBytes + 2);
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    DWORD returned = 0;
    const bool okay = DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, buffer.data(),
        static_cast<DWORD>(buffer.size()), nullptr, 0, &returned, nullptr) != FALSE;
    CloseHandle(handle);
    return okay;
}
#endif

int main(int argc, char** argv) {
    const auto nonce = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    const auto root = fs::temp_directory_path() / ("disasm_source_package_test_" + std::to_string(nonce));
    fs::create_directories(root);
    CHECK(IsSourcePackagePath("code.JS"));
    CHECK(IsSourcePackagePath("app.asar"));
    CHECK(IsSourcePackagePath("component.tsx"));
    CHECK(IsSourcePackagePath("index.htm"));
    CHECK(!IsSourcePackagePath("app.exe"));
    CHECK(!IsSourcePackagePath("folder"));

    const std::string javascript = "const greeting = 'Hello';\nexport function greet(name) { return greeting + name; }\n";
    const auto standalone = root / "standalone.js";
    write(standalone, javascript);
    auto package = LoadSourcePackage(utf8(standalone));
    CHECK(package.ok() && package.kind == SourcePackageKind::Standalone && package.entries.size() == 1);
    CHECK(ReadSourceEntry(package, 0).text == javascript);
    CHECK(!ReadSourceEntry(package, 1).ok());
    CHECK(LoadSourcePackage(utf8(standalone), [] { return true; }).cancelled);
    CHECK(ReadSourceEntry(package, 0, [] { return true; }).cancelled);
    write(standalone, "changed source bytes\n");
    CHECK(!ReadSourceEntry(package, 0).ok());

    // Equal-sized replacement with preserved mtime still changes file identity.
    write(standalone, javascript);
    package = LoadSourcePackage(utf8(standalone));
    const auto originalStamp = fs::last_write_time(standalone);
    fs::rename(standalone, root / "old-source.js");
    write(standalone, std::string(javascript.size(), 'x'));
    fs::last_write_time(standalone, originalStamp);
    CHECK(!ReadSourceEntry(package, 0).ok());

    const auto unicode = root / fs::path(u8"source-\u00e9.ts");
    write(unicode, "const name = '\xC3\xA9';\n");
    package = LoadSourcePackage(utf8(unicode));
    CHECK(package.ok() && ReadSourceEntry(package, 0).ok());
    // Content that is not text is shown as its stored bytes, never refused.
    const auto invalid = root / "invalid.js";
    write(invalid, std::string("binary\0text", 11));
    package = LoadSourcePackage(utf8(invalid));
    auto read = ReadSourceEntry(package, 0);
    CHECK(read.ok() && read.binary() && read.text.empty() && read.bytes == std::string("binary\0text", 11));
    CHECK(!read.decoding.reason.empty() && !DescribeSourceDecoding(read.decoding).empty());
    // Invalid UTF-8 in scripts decodes as Node/Electron do: one U+FFFD per
    // maximal invalid subpart, with the count reported.
    write(invalid, std::string("bad\xc0\xaf", 5));
    package = LoadSourcePackage(utf8(invalid));
    read = ReadSourceEntry(package, 0);
    CHECK(read.ok() && !read.binary() && read.text == "bad\xEF\xBF\xBD\xEF\xBF\xBD");
    CHECK(read.decoding.encoding == SourceTextEncoding::Utf8 && read.decoding.replaced == 2 && !read.decoding.exact);
    CHECK(DescribeSourceDecoding(read.decoding).find("U+FFFD") != std::string::npos);
    write(invalid, "\xED\xA0\x80"); // CESU-8/WTF-8 surrogate
    package = LoadSourcePackage(utf8(invalid));
    read = ReadSourceEntry(package, 0);
    CHECK(read.ok() && read.text == "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD" && read.decoding.replaced == 3);
    write(invalid, "const s = 'caf\xe9';\n"); // Latin-1 byte in a script stays UTF-8 (runtime view)...
    package = LoadSourcePackage(utf8(invalid));
    read = ReadSourceEntry(package, 0);
    CHECK(read.ok() && read.text == "const s = 'caf\xEF\xBF\xBD';\n" && read.decoding.replaced == 1);
    SourceReadOptions legacy; legacy.encoding = SourceTextEncoding::Windows1252; // ...unless the analyst chooses.
    read = ReadSourceEntry(package, 0, {}, legacy);
    CHECK(read.ok() && read.text == "const s = 'caf\xC3\xA9';\n" && read.decoding.requested && !read.decoding.exact);
    SourceReadOptions hex; hex.encoding = SourceTextEncoding::Bytes;
    read = ReadSourceEntry(package, 0, {}, hex);
    CHECK(read.ok() && read.binary() && read.bytes == "const s = 'caf\xe9';\n");
    const auto legacyHtml = root / "legacy.html"; // Markup without UTF-8 sequences falls back to Windows-1252.
    write(legacyHtml, "<p>caf\xe9 \x80 \x81</p>");
    package = LoadSourcePackage(utf8(legacyHtml));
    read = ReadSourceEntry(package, 0);
    CHECK(read.ok() && read.decoding.encoding == SourceTextEncoding::Windows1252 && read.decoding.heuristic);
    CHECK(read.text == "<p>caf\xC3\xA9 \xE2\x82\xAC \xC2\x81</p>");
    const auto bom8 = root / "bom.js";
    write(bom8, "\xEF\xBB\xBFlet a = 1;\n");
    package = LoadSourcePackage(utf8(bom8));
    read = ReadSourceEntry(package, 0);
    CHECK(read.ok() && read.text == "\xEF\xBB\xBFlet a = 1;\n" && read.decoding.bom && read.decoding.exact);
    const auto utf16 = root / "utf16.js";
    write(utf16, std::string("\xff\xfel\0e\0t\0 \0\xe9\0=\0" "1\0;\0\x3d\xd8\0\xde", 22));
    package = LoadSourcePackage(utf8(utf16));
    read = ReadSourceEntry(package, 0);
    CHECK(read.ok() && read.decoding.encoding == SourceTextEncoding::Utf16Le && read.decoding.bom);
    CHECK(read.text == "let \xC3\xA9=1;\xF0\x9F\x98\x80" && !read.decoding.exact && !read.decoding.replaced);
    write(utf16, std::string("\0c\0o\0n\0s\0t\0 \0x\0;\0\n", 18)); // BOM-less UTF-16 BE
    package = LoadSourcePackage(utf8(utf16));
    read = ReadSourceEntry(package, 0);
    CHECK(read.ok() && read.decoding.encoding == SourceTextEncoding::Utf16Be && read.decoding.heuristic);
    CHECK(read.text == "const x;\n");
    write(utf16, std::string("\xff\xfe" "a\0\x00\xd8", 6)); // Unpaired surrogate
    package = LoadSourcePackage(utf8(utf16));
    read = ReadSourceEntry(package, 0);
    CHECK(read.ok() && read.text == "a\xEF\xBF\xBD" && read.decoding.replaced == 1);
    std::string utf32Text;
    CHECK(DecodeSourceBytes(std::string("\xff\xfe\0\0h\0\0\0i\0\0\0", 12), utf32Text).encoding == SourceTextEncoding::Bytes); // UTF-32LE
    // A rare NUL or control character inside a large script keeps it text.
    std::string sparse(20000, 'a');
    sparse[100] = '\0'; sparse[200] = '\x01';
    std::string decoded;
    const auto sparseDecoding = DecodeSourceBytes(sparse, decoded);
    CHECK(sparseDecoding.encoding == SourceTextEncoding::Utf8 && sparseDecoding.exact && decoded == sparse);
    CHECK(sparseDecoding.nulBytes == 1 && sparseDecoding.controls == 1);
    CHECK(DescribeSourceDecoding(DecodeSourceBytes("plain text\n", decoded)).empty());
    CHECK(DecodeSourceBytes("", decoded).encoding == SourceTextEncoding::Utf8 && decoded.empty());
    // Recognised containers are bytes even when mostly printable.
    std::string pe = fakePe(true);
    CHECK(IdentifySourceBinary(pe) == "Windows PE DLL (native module)");
    CHECK(DecodeSourceBytes(pe, decoded).encoding == SourceTextEncoding::Bytes && decoded.empty());
    CHECK(IdentifySourceBinary(fakePe(false)) == "Windows PE image");
    CHECK(IdentifySourceBinary(std::string("\0asm\1\0\0\0", 8)) == "WebAssembly module");
    CHECK(IdentifySourceBinary(std::string("\x10\x05\xde\xc0", 4)) == "V8 code cache (compiled bytecode)");
    CHECK(IdentifySourceBinary("MZ is not a header").empty());
    // Strings: ASCII/UTF-8 and UTF-16LE runs with stored-byte offsets.
    std::string blob = std::string("\0\1", 2) + "hello world" + std::string("\0\2", 2) + std::string("w\0i\0d\0e\0r\0", 10) +
        std::string("\3", 1) + "caf\xC3\xA9s!" + std::string("\0ab\0", 4);
    const auto strings = ExtractSourceStrings(blob, 5);
    CHECK(strings.strings.size() == 3 && !strings.truncated);
    if (strings.strings.size() == 3) {
        CHECK(strings.strings[0].offset == 2 && strings.strings[0].text == "hello world" && !strings.strings[0].wide);
        CHECK(strings.strings[1].offset == 15 && strings.strings[1].text == "wider" && strings.strings[1].wide && strings.strings[1].length == 10);
        CHECK(strings.strings[2].text == "caf\xC3\xA9s!" && strings.strings[2].offset == 26);
    }
    CHECK(ExtractSourceStrings(blob, 5, 1).truncated);
    const auto oversized = root / "oversized.js";
    write(oversized, "x");
    fs::resize_file(oversized, kSourceTextLimit + 1);
    package = LoadSourcePackage(utf8(oversized));
    CHECK(package.ok() && !package.entries[0].readable && !ReadSourceEntry(package, 0).ok());

    const std::string manifest = "{\"name\":\"local-demo\",\"main\":\"./src/main.js\"}";
    const auto project = root / "project";
    write(project / "package.json", manifest);
    write(project / "src/main.js", javascript);
    const std::string nativeModule = fakePe(true);
    write(project / "native.node", nativeModule);
    write(project / "LICENSE", "MIT License\n");
    package = LoadSourcePackage(utf8(project / "package.json"));
    CHECK(package.ok() && package.kind == SourcePackageKind::Directory && package.name == "local-demo");
    CHECK(package.entryPath == "src/main.js");
    CHECK(ReadSourceEntry(package, indexOf(package, "src/main.js")).text == javascript);
    // Native modules are readable as bytes and resolve to their confined file.
    const size_t nativeIndex = indexOf(package, "native.node");
    CHECK(nativeIndex < package.entries.size() && package.entries[nativeIndex].readable);
    read = ReadSourceEntry(package, nativeIndex);
    CHECK(read.ok() && read.binary() && read.bytes == nativeModule && read.decoding.format == "Windows PE DLL (native module)");
    const auto nativeDisk = SourceEntryDiskPath(package, nativeIndex);
    CHECK(!nativeDisk.empty() && fs::equivalent(fs::path(std::u8string(reinterpret_cast<const char8_t*>(nativeDisk.data()), nativeDisk.size())), project / "native.node"));
    CHECK(package.entries[indexOf(package, "LICENSE")].kind == SourceEntryKind::Text);
    CHECK(ReadSourceEntry(package, indexOf(package, "LICENSE")).text == "MIT License\n");
    CHECK(SourceEntryDiskPath(package, package.entries.size()).empty());
    // Package-wide literal search over decoded text; binary entries are skipped.
    std::atomic<size_t> scanned{0};
    SourceSearchOptions searchOptions;
    searchOptions.scannedEntries = &scanned;
    auto found = SearchSourcePackage(package, {"GREETING", "function greet", "", "absent"}, searchOptions);
    CHECK(!found.cancelled && !found.truncated && found.needleHits.size() == 4);
    CHECK(found.needleHits[0] == 2 && found.needleHits[1] == 1 && found.needleHits[2] == 0 && found.needleHits[3] == 0);
    CHECK(found.hits.size() == 3 && found.entriesSkipped >= 1 && scanned.load() == package.entries.size());
    if (found.hits.size() == 3) {
        CHECK(package.entries[found.hits[0].entry].path == "src/main.js");
        CHECK(found.hits[0].offset == 6 && found.hits[0].line == 1 && found.hits[0].needle == 0);
        CHECK(found.hits[1].needle == 1 && found.hits[1].line == 2 && found.hits[1].offset == javascript.find("function greet"));
        CHECK(found.hits[2].line == 2 && found.hits[2].preview.find("return greeting") != std::string::npos);
    }
    searchOptions.caseSensitive = true;
    CHECK(SearchSourcePackage(package, {"GREETING"}, searchOptions).hits.empty());
    searchOptions.caseSensitive = false;
    searchOptions.maxHits = 1;
    found = SearchSourcePackage(package, {"greeting"}, searchOptions);
    CHECK(found.truncated && found.hits.size() == 1 && found.needleHits[0] == 2);
    CHECK(SearchSourcePackage(package, {"greeting"}, {}, [] { return true; }).cancelled);
    auto tampered = package;
    tampered.entries[0].path = "../standalone.js";
    tampered.entries[0].readable = true;
    CHECK(!ReadSourceEntry(tampered, 0).ok());
    int polls = 0;
    CHECK(LoadSourcePackage(utf8(project), [&] { return ++polls > 2; }).cancelled);

    // Header fixtures are written in the official Electron Pickle layout;
    // source is fetched by exact archive range, without archive extraction.
    auto files = json::Value::Obj();
    files.set("package.json", fileEntry(manifest.size(), 0));
    auto nested = json::Value::Obj();
    nested.set("main.js", fileEntry(javascript.size(), manifest.size()));
    auto directory = json::Value::Obj(); directory.set("files", nested);
    files.set("src", directory);
    auto unpacked = json::Value::Obj(); unpacked.set("size", json::Value::Int(20)); unpacked.set("unpacked", json::Value::Bool(true));
    files.set("sidecar.js", unpacked);
    auto link = json::Value::Obj(); link.set("link", json::Value::Str("../../outside.js"));
    files.set("link.js", link);
    // Duplicate payload offsets are legal in current ASAR; neither is copied.
    files.set("alias.js", fileEntry(javascript.size(), manifest.size()));
    auto header = json::Value::Obj(); header.set("files", files);
    const std::string bytes = archive(json::Dump(header, false), manifest + javascript);
    const auto asar = root / "app.asar";
    write(asar, bytes);
    package = LoadSourcePackage(utf8(asar));
    CHECK(package.ok() && package.kind == SourcePackageKind::Asar && package.entries.size() == 5);
    CHECK(package.name == "local-demo" && package.entryPath == "src/main.js");
    CHECK(ReadSourceEntry(package, indexOf(package, "src/main.js")).text == javascript);
    CHECK(ReadSourceEntry(package, indexOf(package, "alias.js")).text == javascript);
    CHECK(!ReadSourceEntry(package, indexOf(package, "link.js")).ok());
    CHECK(!ReadSourceEntry(package, indexOf(package, "sidecar.js")).ok());
    CHECK(package.entries[indexOf(package, "link.js")].link);
    CHECK(package.entries[indexOf(package, "sidecar.js")].unpacked);
    CHECK(SourceEntryDiskPath(package, indexOf(package, "src/main.js")).empty()); // packed bytes have no file
    // Unpacked sidecars are read from the adjacent .unpacked directory only,
    // with the header size and the inspected identity enforced.
    const std::string sidecarText = "module.exports = 42;";
    CHECK(sidecarText.size() == 20);
    write(root / "app.asar.unpacked/sidecar.js", sidecarText);
    package = LoadSourcePackage(utf8(asar));
    const size_t sidecarIndex = indexOf(package, "sidecar.js");
    CHECK(package.ok() && !package.unpackedPath.empty() && package.entries[sidecarIndex].readable);
    CHECK(ReadSourceEntry(package, sidecarIndex).text == sidecarText);
    CHECK(fs::equivalent(fs::path(std::u8string(reinterpret_cast<const char8_t*>(SourceEntryDiskPath(package, sidecarIndex).data()),
                                                SourceEntryDiskPath(package, sidecarIndex).size())), root / "app.asar.unpacked/sidecar.js"));
    write(root / "app.asar.unpacked/sidecar.js", "module.exports = 7;;"); // same size, new bytes
    std::error_code touch;
    fs::last_write_time(root / "app.asar.unpacked/sidecar.js", fs::file_time_type::clock::now() + std::chrono::hours(1), touch);
    CHECK(!ReadSourceEntry(package, sidecarIndex).ok());
    write(root / "app.asar.unpacked/sidecar.js", "too long for the header entry");
    package = LoadSourcePackage(utf8(asar));
    CHECK(package.ok() && !package.entries[indexOf(package, "sidecar.js")].readable);
    CHECK(package.entries[indexOf(package, "sidecar.js")].limitation.find("size") != std::string::npos);
    fs::remove_all(root / "app.asar.unpacked");
#ifdef _WIN32
    const auto elsewhere = root / "elsewhere";
    write(elsewhere / "sidecar.js", sidecarText);
    if (junction(root / "app.asar.unpacked", elsewhere)) {
        package = LoadSourcePackage(utf8(asar));
        CHECK(package.ok() && package.unpackedPath.empty() && !package.entries[indexOf(package, "sidecar.js")].readable);
        fs::remove(root / "app.asar.unpacked");
        CHECK(fs::exists(elsewhere / "sidecar.js"));
    }
#endif
    package = LoadSourcePackage(utf8(asar));
    write(asar, bytes + "changed");
    CHECK(!ReadSourceEntry(package, indexOf(package, "src/main.js")).ok());

    const std::vector<std::string> invalidHeaders = {
        "{}", "{broken", "{\"files\":[]}",
        "{\"files\":{\"../escape.js\":{\"size\":0,\"offset\":\"0\"}}}",
        "{\"files\":{\"C:escape.js\":{\"size\":0,\"offset\":\"0\"}}}",
        "{\"files\":{\"a.js\":{\"size\":1,\"offset\":\"18446744073709551615\"}}}",
        "{\"files\":{\"a.js\":{\"size\":1,\"offset\":\"18446744073709551616\"}}}",
        "{\"files\":{\"a.js\":{\"size\":1,\"offset\":0}}}",
        "{\"files\":{\"a.js\":{\"size\":-1,\"offset\":\"0\"}}}",
        "{\"files\":{\"a.js\":{\"size\":0.5,\"offset\":\"0\"}}}",
        "{\"files\":{\"a.js\":{\"size\":9007199254740992,\"offset\":\"0\"}}}",
        "{\"files\":{\"a.js\":{\"size\":99,\"offset\":\"0\"}}}",
        "{\"files\":{\"a.js\":{\"size\":0,\"offset\":\"0\",\"unpacked\":\"yes\"}}}",
        "{\"files\":{\"a.js\":{\"size\":0,\"offset\":\"0\",\"files\":{}}}}",
        "{\"files\":{\"a.js\":{\"size\":0,\"offset\":\"0\"},\"a.js\":{\"size\":0,\"offset\":\"0\"}}}"
    };
    for (const auto& bad : invalidHeaders) {
        write(asar, archive(bad));
        const auto parsed = LoadSourcePackage(utf8(asar));
        CHECK(!parsed.ok() && parsed.entries.empty());
    }
    for (size_t size = 0; size < 16; ++size) {
        write(asar, bytes.substr(0, size));
        CHECK(!LoadSourcePackage(utf8(asar)).ok());
    }
    auto malformed = bytes; put32(malformed, 4, 0xfffffffcu);
    write(asar, malformed); CHECK(!LoadSourcePackage(utf8(asar)).ok());
    malformed = bytes; put32(malformed, 8, 0);
    write(asar, malformed); CHECK(!LoadSourcePackage(utf8(asar)).ok());
    malformed = bytes; put32(malformed, 12, 0xffffffffu);
    write(asar, malformed); CHECK(!LoadSourcePackage(utf8(asar)).ok());
    std::string deep = "{\"files\":{}}";
    for (int depth = 0; depth < 80; ++depth) deep = "{\"files\":{\"d\":" + deep + "}}";
    write(asar, archive(deep)); CHECK(!LoadSourcePackage(utf8(asar)).ok());

    const auto application = root / "application";
    write(application / "ElectronDemo.exe", "MZ-not-executed");
    write(application / "resources/app.asar", bytes);
    package = LoadSourcePackage(utf8(application / "ElectronDemo.exe"));
    CHECK(package.ok() && package.kind == SourcePackageKind::Asar);
    CHECK(ReadSourceEntry(package, indexOf(package, "src/main.js")).text == javascript);
    CHECK(LoadSourcePackage(utf8(application)).kind == SourcePackageKind::Asar);
    fs::remove(application / "resources/app.asar");
    write(application / "resources/app/package.json", manifest);
    write(application / "resources/app/src/main.js", javascript);
    package = LoadSourcePackage(utf8(application / "ElectronDemo.exe"));
    CHECK(package.ok() && package.kind == SourcePackageKind::Directory && package.entryPath == "src/main.js");
    write(root / "no-sidecars/missing.exe", "MZ-not-executed");
    CHECK(!LoadSourcePackage(utf8(root / "no-sidecars/missing.exe")).ok());
    write(root / "no-sidecars/MISSING.EXE", "MZ-not-executed");
    const auto missingUpper = LoadSourcePackage(utf8(root / "no-sidecars/MISSING.EXE"));
    CHECK(!missingUpper.ok() && missingUpper.error.find("No sibling") != std::string::npos);
    write(application / "ElectronDemo.EXE", "MZ-not-executed");
    CHECK(LoadSourcePackage(utf8(application / "ElectronDemo.EXE")).entryPath == "src/main.js");

    // Symlinks/junctions are never followed. Use an isolated inventory root.
    const auto linkInventory = root / "link-inventory";
    fs::create_directories(linkInventory);
    std::error_code linkError;
    fs::create_directory_symlink(project, linkInventory / "linked-project", linkError);
    bool linkCreated = !linkError;
#ifdef _WIN32
    if (!linkCreated) linkCreated = junction(linkInventory / "linked-project", project);
#endif
    if (linkCreated) {
        const auto inventory = LoadSourcePackage(utf8(linkInventory));
        const size_t linkIndex = indexOf(inventory, "linked-project");
        CHECK(linkIndex < inventory.entries.size() && inventory.entries[linkIndex].link);
        CHECK(indexOf(inventory, "linked-project/src/main.js") == inventory.entries.size());
        CHECK(!ReadSourceEntry(inventory, linkIndex).ok());
        auto injected = inventory;
        SourceEntry nestedEntry;
        nestedEntry.path = "linked-project/src/main.js"; nestedEntry.readable = true;
        nestedEntry.kind = SourceEntryKind::JavaScript; nestedEntry.size = javascript.size();
        injected.entries.push_back(nestedEntry);
        CHECK(!ReadSourceEntry(injected, injected.entries.size() - 1).ok());
        // Remove the junction itself before cleanup; never traverse its target.
        fs::remove(linkInventory / "linked-project");
        CHECK(fs::exists(project / "src/main.js"));
    } else std::puts("SKIP: symlink creation unavailable on this host; traversal/range checks still tested.");

    // ---- Native string links ----
    {
        std::string image = fakePe(true);
        image.replace(300, 11, std::string("openWidget\0", 11));
        image.replace(340, 22, std::string("o\0p\0e\0n\0W\0i\0d\0g\0e\0t\0\0\0", 22));
        image.replace(400, 15, std::string("openWidgetsAll\0", 15));
        auto links = FindNativeString(image, "openWidget");
        CHECK(links.total == 3 && links.hits.size() == 3 && !links.truncated);
        if (links.hits.size() == 3) {
            CHECK(links.hits[0].offset == 300 && links.hits[0].whole && !links.hits[0].wide);
            CHECK(links.hits[1].offset == 340 && links.hits[1].whole && links.hits[1].wide);
            CHECK(links.hits[2].offset == 400 && !links.hits[2].whole);
        }
        links = FindNativeString(image, "openWidget", 1);
        CHECK(links.total == 3 && links.hits.size() == 1 && links.truncated && links.hits[0].offset == 300);
        CHECK(FindNativeString(image, "absentName").hits.empty());
        CHECK(FindNativeString(image, "openWidget", 8, [] { return true; }).cancelled);
        const auto modules = root / "native-modules";
        write(modules / "package.json", "{\"name\":\"natives\"}");
        write(modules / "build/Release/addon.node", image);
        write(modules / "image.png", std::string("\x89PNG\r\n\x1a\n", 8) + std::string(80, 'p') + "openWidget");
        const auto nativePackage = LoadSourcePackage(utf8(modules));
        const auto nativeHits = SearchSourceNativeModules(nativePackage, "openWidget");
        CHECK(!nativeHits.cancelled && nativeHits.modules.size() == 1 && nativeHits.archivedModules == 0);
        if (nativeHits.modules.size() == 1) {
            CHECK(nativePackage.entries[nativeHits.modules[0].entry].path == "build/Release/addon.node");
            CHECK(nativeHits.modules[0].format == "Windows PE DLL (native module)" && nativeHits.modules[0].search.total == 3);
            CHECK(nativeHits.modules[0].error.empty() && !nativeHits.modules[0].diskPath.empty());
        }
        // Modules stored inside an archive are counted, not searched.
        auto nativeFiles = json::Value::Obj();
        nativeFiles.set("addon.node", fileEntry(image.size(), 0));
        auto nativeHeader = json::Value::Obj(); nativeHeader.set("files", nativeFiles);
        write(modules / "packed.asar", archive(json::Dump(nativeHeader, false), image));
        const auto packedHits = SearchSourceNativeModules(LoadSourcePackage(utf8(modules / "packed.asar")), "openWidget");
        CHECK(packedHits.modules.empty() && packedHits.archivedModules == 1);
    }

    // ---- Editing ----
    CHECK(SourceSha256("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(SourceSha256("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(SourceSha256(std::string(1'000'000, 'a')) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    CHECK(SourceSha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    {
        // Each decoding is written back byte-exactly; BOMs survive.
        auto roundTrip = [](const std::string& stored, SourceTextEncoding encoding) {
            std::string text;
            const auto decoding = DecodeSourceBytes(stored, text, encoding);
            const auto encoded = EncodeSourceText(text, decoding);
            return encoded.ok() && encoded.bytes == stored;
        };
        CHECK(roundTrip("\xEF\xBB\xBF" "const x = 1;\n", SourceTextEncoding::Auto));
        CHECK(roundTrip(std::string("\xFF\xFE" "h\0\xE9\0l\0\x3D\xD8\x00\xDE", 12), SourceTextEncoding::Auto));
        CHECK(roundTrip(std::string("\xFE\xFF\0h\0i", 6), SourceTextEncoding::Auto));
        CHECK(roundTrip("caf\xE9 \x80 \x81 \x9D", SourceTextEncoding::Windows1252));
        std::string text;
        auto decoding = DecodeSourceBytes("caf\xE9", text, SourceTextEncoding::Windows1252);
        auto encoded = EncodeSourceText(text + "\xE2\x82\xAC", decoding); // EURO SIGN is 0x80
        CHECK(encoded.ok() && encoded.bytes == "caf\xE9\x80");
        encoded = EncodeSourceText(text + "\xE2\x9C\x93", decoding);       // CHECK MARK has no byte
        CHECK(!encoded.ok() && encoded.error.find("U+2713") != std::string::npos);
        decoding = DecodeSourceBytes("bad\xC0\xAF", text);
        CHECK(!SourceDecodingLossless(decoding) && !EncodeSourceText(text, decoding).ok());
        encoded = EncodeSourceText(text, decoding, true);
        CHECK(encoded.ok() && encoded.bytes == "bad\xEF\xBF\xBD\xEF\xBF\xBD");
        decoding = DecodeSourceBytes("\x7f" "ELF" + std::string(60, '\0'), text);
        CHECK(!EncodeSourceText("x", decoding).ok());
        CHECK(!EncodeSourceText("bad\xC0", DecodeSourceBytes("ok", text)).ok());
    }
    {
        // Loose files: atomic replacement, one pristine backup, stale state refused.
        const auto editing = root / "editing";
        write(editing / "package.json", manifest);
        write(editing / "src/main.js", javascript);
        auto editable = LoadSourcePackage(utf8(editing));
        const size_t mainIndex = indexOf(editable, "src/main.js");
        const std::string edited = javascript + "// edited\n";
        auto saved = SaveSourceEntry(editable, mainIndex, edited);
        CHECK(saved.ok() && saved.backups.size() == 1 && saved.keptBackups.empty() && saved.archivePath.empty());
        CHECK(readFile(editing / "src/main.js") == edited && readFile(editing / "src/main.js.disasm-backup") == javascript);
        CHECK(!SaveSourceEntry(editable, mainIndex, "stale").ok() && readFile(editing / "src/main.js") == edited);
        editable = LoadSourcePackage(utf8(editing));
        CHECK(ReadSourceEntry(editable, indexOf(editable, "src/main.js")).text == edited);
        saved = SaveSourceEntry(editable, indexOf(editable, "src/main.js"), "const again = 1;\n");
        CHECK(saved.ok() && saved.backups.empty() && saved.keptBackups.size() == 1);
        CHECK(readFile(editing / "src/main.js.disasm-backup") == javascript);
        CHECK(!SaveSourceEntry(editable, editable.entries.size(), "x").ok());
    }
    {
        // ASAR: later offsets move, integrity is recomputed, shared bytes stay
        // with their other reader, and sidecar sizes reach the header.
        const auto editing = root / "editing-asar";
        const std::string a = "const a = 1;\n", b = "const b = 2;\n", c = "module.exports = 3;";
        auto integrity = [](const std::string& data, size_t blocks) {
            auto value = json::Value::Obj();
            value.set("algorithm", json::Value::Str("SHA256"));
            value.set("hash", json::Value::Str(SourceSha256(data)));
            value.set("blockSize", json::Value::Int(4 * 1024 * 1024));
            auto list = json::Value::Arr();
            for (size_t i = 0; i < blocks; ++i) list.push(json::Value::Str(SourceSha256(data)));
            value.set("blocks", list);
            return value;
        };
        auto entries = json::Value::Obj();
        entries.set("a.js", fileEntry(a.size(), 0));
        auto bNode = fileEntry(b.size(), a.size());
        bNode.set("integrity", integrity(b, 1));
        auto lib = json::Value::Obj();
        lib.set("b.js", bNode);
        auto libDirectory = json::Value::Obj(); libDirectory.set("files", lib);
        entries.set("lib", libDirectory);
        entries.set("c.js", fileEntry(c.size(), a.size() + b.size()));
        entries.set("same.js", fileEntry(c.size(), a.size() + b.size()));
        auto sidecarNode = json::Value::Obj();
        sidecarNode.set("size", json::Value::Int(static_cast<long long>(c.size())));
        sidecarNode.set("unpacked", json::Value::Bool(true));
        sidecarNode.set("integrity", integrity(c, 1));
        entries.set("u.js", sidecarNode);
        auto asarRoot = json::Value::Obj(); asarRoot.set("files", entries);
        const auto archivePath = editing / "app.asar";
        const std::string original = archive(json::Dump(asarRoot, false), a + b + c);
        write(archivePath, original);
        write(editing / "app.asar.unpacked/u.js", c);
        auto edit = LoadSourcePackage(utf8(archivePath));
        CHECK(edit.ok() && edit.entries.size() == 5);
        auto text = [&](const std::string& name) { return ReadSourceEntry(edit, indexOf(edit, name)).text; };
        const std::string grown = "const b = 'considerably longer';\n";
        auto saved = SaveSourceEntry(edit, indexOf(edit, "lib/b.js"), grown);
        CHECK(saved.ok() && saved.integrityUpdated && saved.backups.size() == 1);
        CHECK(saved.oldHeaderSha256.size() == 64 && saved.newHeaderSha256.size() == 64 && saved.oldHeaderSha256 != saved.newHeaderSha256);
        CHECK(readFile(editing / "app.asar.disasm-backup") == original);
        CHECK(!SaveSourceEntry(edit, indexOf(edit, "a.js"), "stale").ok());
        edit = LoadSourcePackage(utf8(archivePath));
        CHECK(edit.ok() && text("a.js") == a && text("lib/b.js") == grown && text("c.js") == c && text("same.js") == c);
        auto header = asarHeader(archivePath);
        const auto* files = header.find("files");
        const auto* written = files ? files->find("lib") : nullptr;
        written = written ? written->find("files") : nullptr;
        written = written ? written->find("b.js") : nullptr;
        const auto* hash = written && written->find("integrity") ? written->find("integrity")->find("hash") : nullptr;
        CHECK(hash && hash->str == SourceSha256(grown));
        const auto* blocks = written && written->find("integrity") ? written->find("integrity")->find("blocks") : nullptr;
        CHECK(blocks && blocks->arr.size() == 1 && blocks->arr[0].str == SourceSha256(grown));
        CHECK(files && files->find("c.js") && files->find("c.js")->getStr("offset") == std::to_string(a.size() + grown.size()));
        // c.js shares its bytes with same.js: the edit is appended instead.
        const std::string replaced = "module.exports = 'four';";
        saved = SaveSourceEntry(edit, indexOf(edit, "c.js"), replaced);
        CHECK(saved.ok() && !saved.integrityUpdated && saved.backups.empty() && saved.keptBackups.size() == 1);
        edit = LoadSourcePackage(utf8(archivePath));
        CHECK(edit.ok() && text("c.js") == replaced && text("same.js") == c && text("a.js") == a && text("lib/b.js") == grown);
        // A sidecar edit replaces the file and records its new size and hash.
        const std::string sidecarEdit = "module.exports = 'sidecar grew';";
        saved = SaveSourceEntry(edit, indexOf(edit, "u.js"), sidecarEdit);
        CHECK(saved.ok() && !saved.archivePath.empty() && saved.integrityUpdated);
        CHECK(readFile(editing / "app.asar.unpacked/u.js.disasm-backup") == c);
        edit = LoadSourcePackage(utf8(archivePath));
        CHECK(edit.ok() && edit.entries[indexOf(edit, "u.js")].readable && text("u.js") == sidecarEdit);
        CHECK(text("c.js") == replaced && text("same.js") == c);
        // An integrity algorithm the editor does not know is never rewritten.
        auto unknown = json::Value::Obj();
        auto unknownNode = fileEntry(a.size(), 0);
        auto weird = json::Value::Obj(); weird.set("algorithm", json::Value::Str("MD5"));
        unknownNode.set("integrity", weird);
        unknown.set("a.js", unknownNode);
        auto unknownRoot = json::Value::Obj(); unknownRoot.set("files", unknown);
        write(editing / "unknown.asar", archive(json::Dump(unknownRoot, false), a));
        const auto unknownPackage = LoadSourcePackage(utf8(editing / "unknown.asar"));
        CHECK(!SaveSourceEntry(unknownPackage, 0, "changed").ok() && readFile(editing / "unknown.asar") == archive(json::Dump(unknownRoot, false), a));
        CHECK(!fs::exists(editing / "unknown.asar.disasm-backup"));
    }

    // Remove only this test's uniquely named directory, after verifying scope.
    const auto canonicalRoot = fs::canonical(root);
    const auto canonicalTemp = fs::canonical(fs::temp_directory_path());
    CHECK(canonicalRoot.parent_path() == canonicalTemp);
    if (canonicalRoot.parent_path() == canonicalTemp) fs::remove_all(root);

    // Optional interoperability check: a package produced by the official ASAR
    // tool and the original fixture directory. Compare every entry's raw bytes.
    if (argc == 3) {
        const auto actual = LoadSourcePackage(argv[1]);
        CHECK(actual.ok() && actual.kind == SourcePackageKind::Asar);
        const auto expectedRoot = fs::canonical(fs::path(std::u8string(
            reinterpret_cast<const char8_t*>(argv[2]))));
        size_t expectedFiles = 0;
        for (const auto& entry : fs::recursive_directory_iterator(expectedRoot))
            if (entry.is_regular_file()) ++expectedFiles;
        CHECK(actual.entries.size() == expectedFiles);
        for (size_t i = 0; i < actual.entries.size(); ++i) {
            const auto& entry = actual.entries[i];
            const auto read = ReadSourceEntry(actual, i);
            CHECK(read.ok());
            const auto expectedPath = expectedRoot / fs::path(std::u8string(
                reinterpret_cast<const char8_t*>(entry.path.data()), entry.path.size()));
            CHECK(entry.size <= kSourceTextLimit && fs::file_size(expectedPath) == entry.size);
            if (entry.size > kSourceTextLimit) continue;
            std::string expected(static_cast<size_t>(entry.size), '\0');
            std::ifstream reference(expectedPath, std::ios::binary);
            CHECK(bool(reference.read(expected.data(), static_cast<std::streamsize>(expected.size()))));
            CHECK(read.text == expected);
            std::printf("ASAR exact-byte comparison: %s (%llu bytes)\n", entry.path.c_str(),
                        static_cast<unsigned long long>(entry.size));
        }
        std::printf("ASAR interoperability: %zu entries compared\n", actual.entries.size());
    } else CHECK(argc == 1);
    std::printf("JavaScript package tests: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
