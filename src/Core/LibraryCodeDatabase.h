#pragma once

#include "AtomicFile.h"
#include "LibraryCode.h"
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ds {

constexpr size_t kMaxLibraryCodeDatabaseBytes = 16u * 1024u * 1024u;
// Reserve room in the matcher's 4096-record bound for the built-in corpus.
constexpr size_t kMaxLibraryCodeDatabaseEntries = 4000;

struct LibraryCodeDatabaseEntry {
    uint64_t id = 0;
    LibraryCodeSignature signature;
};
struct LibraryCodeDatabase {
    uint64_t lastId = 0;
    std::vector<LibraryCodeDatabaseEntry> entries;
};
struct LibraryCodeDatabaseLoad {
    atomic_file::ReadSource source = atomic_file::ReadSource::None;
    bool missing = false;
    std::string error;
};

std::filesystem::path DefaultLibraryCodeDatabasePath();
bool ValidateLibraryCodeDatabase(const LibraryCodeDatabase&, std::string& error);
bool SerializeLibraryCodeDatabase(const LibraryCodeDatabase&, std::string& text, std::string& error);
bool ParseLibraryCodeDatabase(std::string_view text, LibraryCodeDatabase& out, std::string& error);
// Merges preserve all local definitions; conflicting names remain explicit
// matcher ambiguity. IDs are never reused, even after a deletion.
bool MergeLibraryCodeDatabase(const LibraryCodeDatabase& current, const LibraryCodeDatabase& imported,
                              LibraryCodeDatabase& out, std::string& error);
LibraryCodeDatabaseLoad LoadLibraryCodeDatabaseFile(const std::filesystem::path&, LibraryCodeDatabase& out);
bool SaveLibraryCodeDatabaseFile(const std::filesystem::path&, const LibraryCodeDatabase&, std::string& error);
// Deterministic over serialized catalog contents, for immutable analysis caches.
uint64_t LibraryCodeDatabaseDigest(const LibraryCodeDatabase&);

// Learning only admits a fully decoded, contiguous x86/x64
// body. Every branch must land on an instruction inside the body and the last
// instruction must return. No calls, indirect jumps, or image-relative/absolute
// memory operands. These are structural checks, not proof of routine semantics
// or data provenance (an immediate can be a numeric value or a pointer).
// The caller additionally proves FILE ownership, executable backing, and a
// complete single-chunk discovered function before invoking this helper.
bool ValidateLibraryCodeCapture(Arch arch, uint64_t address, size_t size,
                               std::span<const Instruction> instructions, std::string& error);

} // namespace ds
