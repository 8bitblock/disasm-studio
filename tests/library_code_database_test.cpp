#include "Core/LibraryCodeDatabase.h"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>

using namespace ds;
namespace fs = std::filesystem;
static int failures = 0;
#define CHECK(expression) do { if (!(expression)) { std::cerr << "Line " << __LINE__ << ": " #expression "\n"; ++failures; } } while (0)

static LibraryCodeSignature signature(const char* name = "known_helper") {
    LibraryCodeSignature result;
    result.functionName = name; result.library = "Fixture runtime"; result.variant = "exact build";
    result.provenance = "Authored test body"; result.sourceHash = "FEDCBA9876543210";
    result.bytes = {0x48, 0x89, 0xC8, 0x48, 0x31, 0xD0, 0x90, 0xC3};
    return result;
}
static std::string encode(const LibraryCodeDatabase& database) {
    std::string text, error;
    CHECK(SerializeLibraryCodeDatabase(database, text, error));
    return text;
}

int main() {
    std::string error, text;
    LibraryCodeDatabase original{UINT64_C(0xF000000000000001), {{UINT64_C(0xF000000000000001), signature()}}};
    CHECK(SerializeLibraryCodeDatabase(original, text, error));
    CHECK(text.find("F000000000000001") != std::string::npos);
    CHECK(text.find("library-code") != std::string::npos);
    LibraryCodeDatabase parsed;
    CHECK(ParseLibraryCodeDatabase(text, parsed, error));
    CHECK(encode(parsed) == text);
    CHECK(LibraryCodeDatabaseDigest(parsed) == LibraryCodeDatabaseDigest(original));
    CHECK(LibraryCodeDatabaseDigest({}) != 0);
    const auto retained = encode(parsed);
    for (const auto& bad : {std::string("{}"), std::string("[]"), text + " trailing",
        std::string("{\"version\":1,\"version\":1,\"kind\":\"library-code\",\"lastId\":\"0000000000000000\",\"signatures\":[]}"),
        std::string(kMaxLibraryCodeDatabaseBytes + 1, ' ')}) {
        CHECK(!ParseLibraryCodeDatabase(bad, parsed, error));
        CHECK(encode(parsed) == retained && !error.empty());
    }
    for (int kind = 0; kind < 9; ++kind) {
        auto invalid = original;
        switch (kind) {
            case 0: invalid.entries.front().id = 0; break;
            case 1: invalid.lastId = 0; break;
            case 2: invalid.entries.front().signature.bytes.back() = 0x90; break;
            case 3: invalid.entries.front().signature.sourceHash = "xyz"; break;
            case 4: invalid.entries.front().signature.functionName = "bad\nname"; break;
            case 5: invalid.entries.front().signature.arch = Arch::ARM64; break;
            case 6: invalid.entries.front().signature.mask.assign(8, 0); break;
            case 7: invalid.entries.front().signature.bytes.resize(4097, 0xC3); break;
            case 8: invalid.entries.push_back(invalid.entries.front()); break;
        }
        std::string unchanged = "retained";
        CHECK(!SerializeLibraryCodeDatabase(invalid, unchanged, error) && unchanged == "retained");
        CHECK(!MergeLibraryCodeDatabase(original, invalid, parsed, error));
        CHECK(encode(parsed) == retained);
        CHECK(LibraryCodeDatabaseDigest(invalid) == 0);
    }
    {
        auto invalid = text;
        const auto at = invalid.find("4889C84831D090C3");
        CHECK(at != std::string::npos);
        if (at != std::string::npos) invalid.replace(at, 16, "GG");
        CHECK(!ParseLibraryCodeDatabase(invalid, parsed, error));
        CHECK(encode(parsed) == retained);
    }
    LibraryCodeDatabase current{7, {{2, signature()}}};
    LibraryCodeDatabase incoming{3, {{1, signature()}, {3, signature("renamed_helper")}}};
    LibraryCodeDatabase merged;
    CHECK(MergeLibraryCodeDatabase(current, incoming, merged, error));
    CHECK(merged.lastId == 8 && merged.entries.size() == 2 && merged.entries.back().id == 8);
    CHECK(merged.entries.front().id == 2);
    CHECK(MergeLibraryCodeDatabase(merged, incoming, parsed, error));
    CHECK(encode(parsed) == encode(merged));
    CHECK(LibraryCodeDatabaseDigest(merged) != LibraryCodeDatabaseDigest(current));
    LibraryCodeCatalog ambiguous({merged.entries.front().signature, merged.entries.back().signature});
    CHECK(ambiguous.match(Arch::X64, signature().bytes).state == LibraryCodeMatchState::Ambiguous);
    auto deleted = merged;
    deleted.entries.pop_back();
    CHECK(MergeLibraryCodeDatabase(deleted, incoming, parsed, error));
    CHECK(parsed.lastId == 9 && parsed.entries.back().id == 9);
    CHECK(!MergeLibraryCodeDatabase({UINT64_MAX, {}}, incoming, parsed, error));
    LibraryCodeDatabase full;
    for (size_t i = 0; i < kMaxLibraryCodeDatabaseEntries; ++i)
        full.entries.push_back({++full.lastId, signature(("function_" + std::to_string(i)).c_str())});
    CHECK(ValidateLibraryCodeDatabase(full, error));
    CHECK(!MergeLibraryCodeDatabase(full, incoming, parsed, error));

    // Real atomic persistence, corruption recovery, selected-import rejection,
    // and failed-save retention all exercise the same implementation as the UI.
    const auto root = fs::temp_directory_path() /
        ("ds_library_code_test_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    fs::create_directories(root);
    const auto path = root / "library-code.json";
    auto loaded = LoadLibraryCodeDatabaseFile(path, parsed);
    CHECK(loaded.missing && loaded.source == atomic_file::ReadSource::None);
    CHECK(SaveLibraryCodeDatabaseFile(path, current, error));
    CHECK(SaveLibraryCodeDatabaseFile(path, merged, error));
    loaded = LoadLibraryCodeDatabaseFile(path, parsed);
    CHECK(loaded.source == atomic_file::ReadSource::Primary && encode(parsed) == encode(merged));
    { std::ofstream corrupt(path); corrupt << "broken"; }
    loaded = LoadLibraryCodeDatabaseFile(path, parsed);
    CHECK(loaded.source == atomic_file::ReadSource::Backup && encode(parsed) == encode(current));
    CHECK(loaded.error.empty());
    CHECK(atomic_file::Read(path, text, kMaxLibraryCodeDatabaseBytes));
    CHECK(!ParseLibraryCodeDatabase(text, parsed, error));
    CHECK(encode(parsed) == encode(current));
    const auto blocker = root / "ordinary_file";
    { std::ofstream file(blocker); file << "keep"; }
    CHECK(!SaveLibraryCodeDatabaseFile(blocker / "catalog.json", current, error));
    CHECK(SaveLibraryCodeDatabaseFile(root / "empty.json", {}, error));
    loaded = LoadLibraryCodeDatabaseFile(root / "empty.json", parsed);
    CHECK(!loaded.missing && loaded.source == atomic_file::ReadSource::Primary && parsed.entries.empty());
    fs::remove_all(root);

    // Full-body learning proof: VA zero, branch boundaries, external control
    // flow, decoder gaps, partial bodies, and relocation-dependent memory.
    std::vector<Instruction> body(4);
    body[0].address = 0; body[0].length = 3;
    body[1].address = 3; body[1].length = 3;
    body[2].address = 6; body[2].length = 1;
    body[3].address = 7; body[3].length = 1; body[3].flow.kind = FlowKind::Return;
    CHECK(ValidateLibraryCodeCapture(Arch::X64, 0, 8, body, error));
    CHECK(!ValidateLibraryCodeCapture(Arch::X64, 0, 9, body, error));
    CHECK(!ValidateLibraryCodeCapture(Arch::ARM64, 0, 8, body, error));
    CHECK(!ValidateLibraryCodeCapture(Arch::X64, UINT64_MAX - 3, 8, body, error));
    auto changed = body;
    changed[1].address = 4;
    CHECK(!ValidateLibraryCodeCapture(Arch::X64, 0, 8, changed, error));
    changed = body;
    changed[1].flow = {FlowKind::ConditionalBranch, true, 0};
    CHECK(ValidateLibraryCodeCapture(Arch::X64, 0, 8, changed, error));
    changed[1].flow.directTarget = 1;
    CHECK(!ValidateLibraryCodeCapture(Arch::X64, 0, 8, changed, error));
    changed[1].flow.directTarget = 8;
    CHECK(!ValidateLibraryCodeCapture(Arch::X64, 0, 8, changed, error));
    for (auto kind : {FlowKind::DirectCall, FlowKind::IndirectCall, FlowKind::IndirectBranch, FlowKind::Switch}) {
        changed = body; changed[1].flow = {kind, true, 0};
        CHECK(!ValidateLibraryCodeCapture(Arch::X64, 0, 8, changed, error));
    }
    changed = body;
    TypedOperand memory;
    memory.kind = OperandKind::Memory; memory.baseRegister = "rip"; memory.pcRelative = true;
    changed[0].typedOperands.push_back(memory);
    CHECK(!ValidateLibraryCodeCapture(Arch::X64, 0, 8, changed, error));
    changed[0].typedOperands.front().pcRelative = false;
    changed[0].typedOperands.front().baseRegister.clear();
    CHECK(!ValidateLibraryCodeCapture(Arch::X64, 0, 8, changed, error));
    changed[0].typedOperands.front().baseRegister = "rcx";
    CHECK(ValidateLibraryCodeCapture(Arch::X64, 0, 8, changed, error));
    changed.back().flow.kind = FlowKind::None;
    CHECK(!ValidateLibraryCodeCapture(Arch::X64, 0, 8, changed, error));
    std::cout << "library_code_database_test: " << (failures ? "FAILED" : "passed") << " (" << failures << " failures)\n";
    return failures ? 1 : 0;
}
