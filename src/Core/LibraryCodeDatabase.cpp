#include "LibraryCodeDatabase.h"
#include "Json.h"

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <unordered_set>
#ifdef _WIN32
#include <windows.h>
#endif

namespace ds {
namespace {
bool fail(std::string& error, const char* message) { error = message; return false; }
std::string hex(uint64_t value) {
    char text[17]{};
    std::snprintf(text, sizeof(text), "%016llX", static_cast<unsigned long long>(value));
    return text;
}
bool hexValue(const json::Value* value, uint64_t& out) {
    if (!value || !value->isStr() || value->str.size() != 16) return false;
    const auto result = std::from_chars(value->str.data(), value->str.data() + 16, out, 16);
    return result.ec == std::errc{} && result.ptr == value->str.data() + 16;
}
bool field(const json::Value& value, const char* key, std::string& out, bool required = true) {
    const auto* item = value.find(key);
    if (!item) return !required;
    if (!item->isStr()) return false;
    out = item->str;
    return true;
}
std::string bytesText(const std::vector<uint8_t>& bytes) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (const auto byte : bytes) { result += digits[byte >> 4]; result += digits[byte & 15]; }
    return result;
}
bool parseBytes(const std::string& text, std::vector<uint8_t>& out) {
    if (text.size() % 2 || text.size() > 8192) return false;
    std::vector<uint8_t> result;
    result.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        unsigned value = 0;
        const auto parsed = std::from_chars(text.data() + i, text.data() + i + 2, value, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != text.data() + i + 2 || value > 255) return false;
        result.push_back(static_cast<uint8_t>(value));
    }
    out = std::move(result);
    return true;
}
bool sameDefinition(const LibraryCodeSignature& a, const LibraryCodeSignature& b) {
    return a.arch == b.arch && a.functionName == b.functionName && a.library == b.library &&
        a.variant == b.variant && a.abi == b.abi && a.bytes == b.bytes && a.mask == b.mask &&
        a.provenance == b.provenance && a.sourceHash == b.sourceHash;
}
} // namespace

std::filesystem::path DefaultLibraryCodeDatabasePath() {
#ifdef _WIN32
    const DWORD needed = GetEnvironmentVariableW(L"APPDATA", nullptr, 0);
    if (!needed || needed > 32768) return {};
    std::wstring value(needed, L'\0');
    const DWORD count = GetEnvironmentVariableW(L"APPDATA", value.data(), needed);
    if (!count || count >= needed) return {};
    value.resize(count);
    return std::filesystem::path(value) / L"DisasmStudio" / L"library-code.json";
#else
    const char* base = std::getenv("HOME");
    return base && *base ? std::filesystem::path(base) / ".disasmstudio" / "library-code.json"
                         : std::filesystem::path{};
#endif
}

bool ValidateLibraryCodeDatabase(const LibraryCodeDatabase& database, std::string& error) {
    error.clear();
    if (database.entries.size() > kMaxLibraryCodeDatabaseEntries)
        return fail(error, "The library-code catalog exceeds 4000 signatures.");
    std::unordered_set<uint64_t> ids;
    size_t total = 0;
    for (const auto& entry : database.entries) {
        if (!entry.id || entry.id > database.lastId || !ids.insert(entry.id).second)
            return fail(error, "A library-code identity is zero, duplicated, or newer than lastId.");
        error = ValidateLibraryCodeSignature(entry.signature);
        if (!error.empty()) return false;
        if (!entry.signature.sourceHash.empty()) {
            const auto value = json::Value::Str(entry.signature.sourceHash);
            uint64_t hash = 0;
            if (!hexValue(&value, hash)) return fail(error, "Source hashes must contain exactly 16 hexadecimal digits.");
        }
        total += entry.signature.bytes.size() * 2 + entry.signature.mask.size() * 2 +
            entry.signature.functionName.size() + entry.signature.library.size() + entry.signature.variant.size() +
            entry.signature.abi.size() + entry.signature.provenance.size() + entry.signature.sourceHash.size();
        if (total > kMaxLibraryCodeDatabaseBytes) return fail(error, "The library-code catalog exceeds 16 MiB.");
    }
    return true;
}

bool SerializeLibraryCodeDatabase(const LibraryCodeDatabase& database, std::string& text, std::string& error) {
    if (!ValidateLibraryCodeDatabase(database, error)) return false;
    auto root = json::Value::Obj();
    root.set("version", json::Value::Int(1));
    root.set("kind", json::Value::Str("library-code"));
    root.set("lastId", json::Value::Str(hex(database.lastId)));
    auto entries = json::Value::Arr();
    for (const auto& entry : database.entries) {
        const auto& signature = entry.signature;
        auto value = json::Value::Obj();
        value.set("id", json::Value::Str(hex(entry.id)));
        value.set("architecture", json::Value::Str(signature.arch == Arch::X64 ? "x64" : "x86"));
        value.set("name", json::Value::Str(signature.functionName));
        value.set("library", json::Value::Str(signature.library));
        value.set("variant", json::Value::Str(signature.variant));
        value.set("abi", json::Value::Str(signature.abi));
        value.set("bytes", json::Value::Str(bytesText(signature.bytes)));
        if (!signature.mask.empty()) value.set("mask", json::Value::Str(bytesText(signature.mask)));
        if (!signature.provenance.empty()) value.set("provenance", json::Value::Str(signature.provenance));
        if (!signature.sourceHash.empty()) value.set("sourceHash", json::Value::Str(signature.sourceHash));
        entries.push(std::move(value));
    }
    root.set("signatures", std::move(entries));
    std::string candidate = json::Dump(root);
    if (candidate.size() > kMaxLibraryCodeDatabaseBytes) return fail(error, "The serialized library-code catalog exceeds 16 MiB.");
    text = std::move(candidate);
    return true;
}

bool ParseLibraryCodeDatabase(std::string_view text, LibraryCodeDatabase& out, std::string& error) {
    error.clear();
    if (text.size() > kMaxLibraryCodeDatabaseBytes) return fail(error, "The library-code file exceeds 16 MiB.");
    json::JsonParseLimits limits;
    limits.maxDepth = 8; limits.maxNodes = 80000; limits.maxContainerEntries = kMaxLibraryCodeDatabaseEntries;
    limits.maxStringBytes = kMaxLibraryCodeDatabaseBytes; limits.maxStringTokenBytes = 49152;
    json::Value root;
    if (!json::Parse(std::string(text), root, limits) || !root.isObj()) return fail(error, "Invalid library-code catalog JSON.");
    const auto* version = root.find("version");
    const auto* kind = root.find("kind");
    const auto* entries = root.find("signatures");
    LibraryCodeDatabase candidate;
    if (!version || !version->isNum() || version->num != 1 || !kind || !kind->isStr() ||
        kind->str != "library-code" || !hexValue(root.find("lastId"), candidate.lastId) || !entries || !entries->isArr())
        return fail(error, "Expected a version-1 library-code catalog with lastId and signatures.");
    for (const auto& value : entries->arr) {
        LibraryCodeDatabaseEntry entry;
        auto& signature = entry.signature;
        std::string architecture, bytes, mask;
        if (!value.isObj() || !hexValue(value.find("id"), entry.id) ||
            !field(value, "architecture", architecture) || !field(value, "name", signature.functionName) ||
            !field(value, "library", signature.library) || !field(value, "variant", signature.variant) ||
            !field(value, "abi", signature.abi) || !field(value, "bytes", bytes) ||
            !field(value, "mask", mask, false) || !field(value, "provenance", signature.provenance, false) ||
            !field(value, "sourceHash", signature.sourceHash, false) || !parseBytes(bytes, signature.bytes) ||
            !parseBytes(mask, signature.mask) || (architecture != "x86" && architecture != "x64"))
            return fail(error, "A library-code record has missing, invalid, or incorrectly typed fields.");
        signature.arch = architecture == "x64" ? Arch::X64 : Arch::X86;
        candidate.entries.push_back(std::move(entry));
    }
    if (!ValidateLibraryCodeDatabase(candidate, error)) return false;
    out = std::move(candidate);
    return true;
}

bool MergeLibraryCodeDatabase(const LibraryCodeDatabase& current, const LibraryCodeDatabase& imported,
                              LibraryCodeDatabase& out, std::string& error) {
    if (!ValidateLibraryCodeDatabase(current, error) || !ValidateLibraryCodeDatabase(imported, error)) return false;
    LibraryCodeDatabase candidate = current;
    for (const auto& entry : imported.entries) {
        if (std::any_of(candidate.entries.begin(), candidate.entries.end(), [&](const auto& existing) {
            return sameDefinition(existing.signature, entry.signature);
        })) continue;
        auto added = entry;
        if (added.id <= candidate.lastId) {
            if (candidate.lastId == UINT64_MAX) return fail(error, "Library-code identities are exhausted.");
            added.id = ++candidate.lastId;
        } else candidate.lastId = added.id;
        candidate.entries.push_back(std::move(added));
        if (candidate.entries.size() > kMaxLibraryCodeDatabaseEntries)
            return fail(error, "The merged library-code catalog exceeds 4000 signatures.");
    }
    std::string encoded;
    if (!SerializeLibraryCodeDatabase(candidate, encoded, error)) return false;
    out = std::move(candidate);
    return true;
}

LibraryCodeDatabaseLoad LoadLibraryCodeDatabaseFile(const std::filesystem::path& path, LibraryCodeDatabase& out) {
    LibraryCodeDatabaseLoad result;
    if (path.empty()) { result.error = "No library-code catalog path is available."; return result; }
    std::string text;
    LibraryCodeDatabase candidate;
    result.source = atomic_file::ReadValidated(path, text, [&](std::string_view value) {
        return ParseLibraryCodeDatabase(value, candidate, result.error);
    }, kMaxLibraryCodeDatabaseBytes);
    if (result.source != atomic_file::ReadSource::None) {
        out = std::move(candidate); result.error.clear(); return result;
    }
    std::error_code primaryError, backupError;
    const bool primary = std::filesystem::exists(path, primaryError);
    const bool backup = std::filesystem::exists(atomic_file::BackupPath(path), backupError);
    result.missing = !primary && !backup && !primaryError && !backupError;
    if (!result.missing && result.error.empty()) result.error = "Neither the library-code catalog nor its backup could be read.";
    return result;
}

bool SaveLibraryCodeDatabaseFile(const std::filesystem::path& path, const LibraryCodeDatabase& database, std::string& error) {
    std::string text;
    if (!SerializeLibraryCodeDatabase(database, text, error)) return false;
    if (!atomic_file::Write(path, text)) return fail(error, "Library-code save failed; the previous file/backup remains available.");
    error.clear();
    return true;
}

uint64_t LibraryCodeDatabaseDigest(const LibraryCodeDatabase& database) {
    std::string text, error;
    if (!SerializeLibraryCodeDatabase(database, text, error)) return 0;
    uint64_t digest = UINT64_C(14695981039346656037);
    for (unsigned char byte : text) { digest ^= byte; digest *= UINT64_C(1099511628211); }
    return digest ? digest : 1;
}

bool ValidateLibraryCodeCapture(Arch arch, uint64_t address, size_t size,
                               std::span<const Instruction> instructions, std::string& error) {
    error.clear();
    if ((arch != Arch::X86 && arch != Arch::X64) || size < 8 || size > 4096 ||
        address > UINT64_MAX - size || instructions.empty())
        return fail(error, "Learning requires a complete x86/x64 function of 8 to 4096 bytes.");
    uint64_t next = address;
    std::unordered_set<uint64_t> starts;
    for (const auto& instruction : instructions) {
        if (!instruction.length || instruction.address != next || instruction.length > address + size - next)
            return fail(error, "The function body is not completely decoded into contiguous instructions.");
        starts.insert(next);
        next += instruction.length;
        if (InstructionIsCall(instruction) || instruction.flow.kind == FlowKind::IndirectBranch ||
            instruction.flow.kind == FlowKind::Switch || instruction.flow.kind == FlowKind::SubroutineCall ||
            instruction.flow.kind == FlowKind::SubroutineReturn || !instruction.extraTargets.empty() || instruction.farTarget.valid)
            return fail(error, "Learning refuses calls, indirect control flow, and far transfers.");
        for (const auto& operand : instruction.typedOperands)
            if (operand.kind == OperandKind::Pointer || (operand.kind == OperandKind::Memory &&
                (operand.pcRelative || (operand.baseRegister.empty() && operand.indexRegister.empty()))))
                return fail(error, "Learning refuses image-relative or absolute memory references.");
    }
    if (next != address + size || !InstructionIsReturn(instructions.back()))
        return fail(error, "The complete function body must end at a decoded return.");
    for (const auto& instruction : instructions) {
        if (InstructionIsReturn(instruction)) continue;
        if (instruction.isBranch || instruction.flow.kind != FlowKind::None) {
            uint64_t target = 0;
            if (!TryGetDirectTarget(instruction, target) || !starts.contains(target))
                return fail(error, "Every learned branch must target an instruction inside this function.");
        }
    }
    return true;
}

} // namespace ds
