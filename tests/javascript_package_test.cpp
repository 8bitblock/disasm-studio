#include "Core/JavaScriptPackage.h"
#include "Core/Json.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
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
    const auto invalid = root / "invalid.js";
    write(invalid, std::string("binary\0text", 11));
    package = LoadSourcePackage(utf8(invalid));
    CHECK(!ReadSourceEntry(package, 0).ok());
    write(invalid, std::string("bad\xc0\xaf", 5));
    package = LoadSourcePackage(utf8(invalid));
    CHECK(!ReadSourceEntry(package, 0).ok());
    write(invalid, "\xED\xA0\x80");
    package = LoadSourcePackage(utf8(invalid));
    CHECK(!ReadSourceEntry(package, 0).ok());
    const auto oversized = root / "oversized.js";
    write(oversized, "x");
    fs::resize_file(oversized, kSourceTextLimit + 1);
    package = LoadSourcePackage(utf8(oversized));
    CHECK(package.ok() && !package.entries[0].readable && !ReadSourceEntry(package, 0).ok());

    const std::string manifest = "{\"name\":\"local-demo\",\"main\":\"./src/main.js\"}";
    const auto project = root / "project";
    write(project / "package.json", manifest);
    write(project / "src/main.js", javascript);
    write(project / "native.node", "binary");
    package = LoadSourcePackage(utf8(project / "package.json"));
    CHECK(package.ok() && package.kind == SourcePackageKind::Directory && package.name == "local-demo");
    CHECK(package.entryPath == "src/main.js");
    CHECK(ReadSourceEntry(package, indexOf(package, "src/main.js")).text == javascript);
    CHECK(!ReadSourceEntry(package, indexOf(package, "native.node")).ok());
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
