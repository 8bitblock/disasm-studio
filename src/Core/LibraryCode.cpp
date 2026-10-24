#include "LibraryCode.h"

#include <algorithm>
#include <array>
#include <initializer_list>
#include <limits>
#include <stdexcept>
#include <utility>

namespace ds {
namespace {

#include "LibraryCodeMsvcCatalog.inc"

uint64_t entryKey(Arch arch, std::span<const uint8_t> bytes) {
    uint64_t key = static_cast<uint64_t>(arch) << 32;
    for (size_t i = 0; i != 4; ++i) key |= uint64_t(bytes[i]) << (i * 8);
    return key;
}

bool validText(const std::string& text, size_t limit, bool required) {
    if ((required && text.empty()) || text.size() > limit) return false;
    return std::none_of(text.begin(), text.end(), [](unsigned char ch) {
        return ch < 0x20 || ch == 0x7f;
    });
}

// Small assembly authoring helper: branch displacements are resolved from
// explicit labels so editing a canonical body cannot silently stale a jump.
// It runs only while constructing the immutable built-in catalog.
struct Body {
    std::vector<uint8_t> bytes;
    std::array<size_t, 4> labels{};
    std::array<bool, 4> defined{};
    std::vector<std::pair<size_t, size_t>> fixups;
    void emit(std::initializer_list<uint8_t> data) {
        bytes.insert(bytes.end(), data.begin(), data.end());
    }
    void label(size_t id) { labels[id] = bytes.size(); defined[id] = true; }
    void branch(uint8_t opcode, size_t labelId) {
        emit({opcode, 0}); fixups.emplace_back(bytes.size() - 1, labelId);
    }
    std::vector<uint8_t> finish() {
        for (const auto& [offset, id] : fixups) {
            const ptrdiff_t delta = static_cast<ptrdiff_t>(labels[id]) -
                static_cast<ptrdiff_t>(offset + 1);
            if (!defined[id] || delta < -128 || delta > 127)
                throw std::logic_error("Invalid authored library-code branch");
            bytes[offset] = static_cast<uint8_t>(delta);
        }
        return std::move(bytes);
    }
};

enum class Abi { Cdecl, Win64, SystemV };
enum class Routine { Memcpy, Memmove, Memset, Strlen, Strcmp, Memcmp };

LibraryCodeSignature canonical(Routine routine, Abi abi) {
    const bool wide = abi != Abi::Cdecl;
    const bool onePointer = routine == Routine::Strlen || routine == Routine::Memset;
    const bool count = routine != Routine::Strlen && routine != Routine::Strcmp;
    Body b;
    // Preserve EDI/ESI in cdecl and RDI/RSI in Win64; System V makes them
    // volatile. All three ABIs require DF clear on entry and return.
    if (abi != Abi::SystemV) {
        b.emit({0x57}); // push [r]di
        if (!onePointer) b.emit({0x56}); // push [r]si
    }
    if (abi == Abi::Cdecl) {
        const uint8_t first = onePointer ? 8 : 12;
        b.emit({0x8b, 0x7c, 0x24, first}); // mov edi,[esp+arg1]
        if (!onePointer) b.emit({0x8b, 0x74, 0x24, uint8_t(first + 4)});
        if (routine == Routine::Memset) b.emit({0x8b, 0x44, 0x24, 12});
        if (count) b.emit({0x8b, 0x4c, 0x24, uint8_t(first + 8)});
    } else if (abi == Abi::Win64) {
        b.emit({0x48, 0x89, 0xcf}); // mov rdi,rcx
        if (!onePointer) b.emit({0x48, 0x89, 0xd6}); // mov rsi,rdx
        if (routine == Routine::Memset) b.emit({0x89, 0xd0}); // mov eax,edx
        if (count) b.emit({0x4c, 0x89, 0xc1}); // mov rcx,r8
    } else {
        if (routine == Routine::Memset) b.emit({0x89, 0xf0}); // mov eax,esi
        if (count) b.emit({0x48, 0x89, 0xd1}); // mov rcx,rdx
    }

    auto movReturn = [&] { if (wide) b.emit({0x48}); b.emit({0x89, 0xf8}); };
    auto testCount = [&] { if (wide) b.emit({0x48}); b.emit({0x85, 0xc9}); };
    auto incDest = [&] { if (wide) b.emit({0x48}); b.emit({0xff, 0xc7}); };
    auto incSource = [&] { if (wide) b.emit({0x48}); b.emit({0xff, 0xc6}); };
    constexpr size_t loop = 0, forward = 1, done = 2;
    switch (routine) {
    case Routine::Memcpy:
        movReturn();
        b.emit({0xf3, 0xa4}); // rep movsb
        break;
    case Routine::Memmove:
        movReturn();
        testCount(); b.branch(0x74, done);
        if (wide) b.emit({0x48}); b.emit({0x39, 0xf7}); // cmp [r]di,[r]si
        b.branch(0x76, forward); // jbe forward
        if (wide) b.emit({0x48}); b.emit({0x8d, 0x74, 0x0e, 0xff});
        if (wide) b.emit({0x48}); b.emit({0x8d, 0x7c, 0x0f, 0xff});
        b.emit({0xfd, 0xf3, 0xa4, 0xfc}); // std; rep movsb; cld
        b.branch(0xeb, done);
        b.label(forward); b.emit({0xf3, 0xa4});
        b.label(done);
        break;
    case Routine::Memset:
        if (wide) b.emit({0x48}); b.emit({0x89, 0xfa}); // mov [r]dx,[r]di
        b.emit({0xf3, 0xaa}); // rep stosb
        if (wide) b.emit({0x48}); b.emit({0x89, 0xd0}); // mov [r]ax,[r]dx
        break;
    case Routine::Strlen:
        movReturn();
        b.label(loop);
        b.emit({0x80, 0x38, 0}); // cmp byte ptr [[r]ax],0
        b.branch(0x74, done);
        if (wide) b.emit({0x48}); b.emit({0xff, 0xc0}); // inc [r]ax
        b.branch(0xeb, loop);
        b.label(done);
        if (wide) b.emit({0x48}); b.emit({0x29, 0xf8}); // sub [r]ax,[r]di
        break;
    case Routine::Strcmp:
        b.label(loop);
        b.emit({0x0f, 0xb6, 0x07, 0x0f, 0xb6, 0x16, 0x29, 0xd0});
        b.branch(0x75, done); // movzx eax,[di]; movzx edx,[si]; sub eax,edx; jne
        b.emit({0x85, 0xd2}); b.branch(0x74, done); // test edx,edx; jz
        incDest(); incSource(); b.branch(0xeb, loop);
        b.label(done);
        break;
    case Routine::Memcmp:
        b.emit({0x31, 0xc0}); testCount(); b.branch(0x74, done);
        b.label(loop);
        b.emit({0x0f, 0xb6, 0x07, 0x0f, 0xb6, 0x16, 0x29, 0xd0});
        b.branch(0x75, done);
        incDest(); incSource();
        if (wide) b.emit({0x48}); b.emit({0xff, 0xc9}); // dec [r]cx
        b.branch(0x75, loop);
        b.label(done);
        break;
    }
    if (abi != Abi::SystemV) {
        if (!onePointer) b.emit({0x5e});
        b.emit({0x5f});
    }
    b.emit({0xc3});
    static constexpr const char* names[] = {
        "memcpy", "memmove", "memset", "strlen", "strcmp", "memcmp"};
    LibraryCodeSignature s;
    s.arch = wide ? Arch::X64 : Arch::X86;
    s.functionName = names[static_cast<size_t>(routine)];
    s.library = "C standard library routine (vendor unknown)";
    s.abi = abi == Abi::Cdecl ? "x86 cdecl" : abi == Abi::Win64 ? "Win64" : "x64 System V";
    s.variant = s.abi + (routine <= Routine::Memset ? " canonical REP byte body" : " canonical scalar byte body");
    s.provenance = "DisasmStudio independently authored complete routine; no compiler/vendor attribution";
    s.bytes = b.finish();
    return s;
}

} // namespace

std::string ValidateLibraryCodeSignature(const LibraryCodeSignature& s) {
    if (s.arch != Arch::X86 && s.arch != Arch::X64) return "Only x86 and x64 bodies are supported";
    if (!validText(s.functionName, 256, true) || !validText(s.library, 512, true) ||
        !validText(s.variant, 512, true) || !validText(s.abi, 128, true) ||
        !validText(s.provenance, 2048, false) || !validText(s.sourceHash, 256, false))
        return "Missing, oversized or control-containing signature metadata";
    if (s.bytes.size() < 8 || s.bytes.size() > LibraryCodeMaxBodyBytes)
        return "Body must contain 8 through 4096 bytes";
    if (!s.mask.empty() && s.mask.size() != s.bytes.size()) return "Mask length differs from body length";
    size_t significant = 0;
    for (size_t i = 0; i < s.bytes.size(); ++i) {
        const uint8_t mask = s.mask.empty() ? 0xff : s.mask[i];
        if (mask != 0 && mask != 0xff) return "Mask bytes must be FF or 00";
        if (i < 4 && mask != 0xff) return "Entry anchor must contain four exact bytes";
        significant += mask == 0xff;
    }
    if (significant < 8 || significant < s.bytes.size() - s.bytes.size() / 4)
        return "At least eight bytes and three quarters of the body must be exact";
    const size_t n = s.bytes.size();
    // Conservatively protect the immediate as well when a final C3 byte could
    // be the high byte of a C2 imm16 return rather than a one-byte return.
    size_t returnBytes = s.bytes[n - 3] == 0xc2 ? 3 : s.bytes.back() == 0xc3 ? 1 : 0;
    if (!returnBytes) return "Body must end at a near return";
    for (size_t i = n - returnBytes; i < n; ++i)
        if (!s.mask.empty() && s.mask[i] != 0xff) return "Terminal return must be exact";
    return {};
}

LibraryCodeCatalog::LibraryCodeCatalog(std::vector<LibraryCodeSignature> input) {
    const size_t count = (std::min)(input.size(), LibraryCodeMaxSignatures);
    if (input.size() > count) errors_.emplace_back("Catalog exceeds 4096 signatures; excess entries rejected");
    size_t totalBytes = 0;
    for (size_t i = 0; i < count; ++i) {
        auto& s = input[i];
        const auto error = ValidateLibraryCodeSignature(s);
        if (!error.empty()) { errors_.push_back("Entry " + std::to_string(i + 1) + ": " + error); continue; }
        const size_t entryBytes = s.bytes.size() + s.mask.size();
        if (entryBytes > LibraryCodeMaxCatalogBytes - totalBytes) {
            errors_.emplace_back("Catalog exceeds 16 MiB byte/mask storage; remaining entries rejected");
            break;
        }
        totalBytes += entryBytes;
        entryIndex_[entryKey(s.arch, s.bytes)].push_back(signatures_.size());
        signatures_.push_back(std::move(s));
    }
}

LibraryCodeMatch LibraryCodeCatalog::match(Arch arch, std::span<const uint8_t> fileBytes,
    uint64_t declaredSize, bool exactSize, size_t* comparisonBudget) const {
    LibraryCodeMatch result;
    if (fileBytes.size() < 8 || (exactSize && declaredSize == 0)) return result;
    const auto found = entryIndex_.find(entryKey(arch, fileBytes));
    if (found == entryIndex_.end()) return result;
    const LibraryCodeSignature* first = nullptr;
    bool conflict = false, librarySame = true, abiSame = true, sourceSame = true;
    auto consume = [&]() {
        if (!comparisonBudget) return true;
        if (*comparisonBudget == 0) return false;
        --*comparisonBudget; return true;
    };
    for (size_t index : found->second) {
        if (!consume()) { result = {}; result.budgetExhausted = true; return result; }
        const auto& s = signatures_[index];
        if (s.bytes.size() > fileBytes.size() ||
            (declaredSize && s.bytes.size() > declaredSize) ||
            (exactSize && s.bytes.size() != declaredSize)) continue;
        bool equal = true;
        for (size_t i = 0; i < s.bytes.size(); ++i) {
            if (!consume()) { result = {}; result.budgetExhausted = true; return result; }
            if ((s.mask.empty() || s.mask[i]) && fileBytes[i] != s.bytes[i]) { equal = false; break; }
        }
        if (!equal) continue;
        ++result.candidateCount;
        if (!first) { first = &s; continue; }
        conflict |= first->functionName != s.functionName;
        librarySame &= first->library == s.library;
        abiSame &= first->abi == s.abi;
        sourceSame &= first->sourceHash == s.sourceHash;
    }
    if (!first) return result;
    if (conflict) {
        result.state = LibraryCodeMatchState::Ambiguous;
        result.evidence = std::to_string(result.candidateCount) + " complete body signatures disagree on function identity";
        return result;
    }
    result.state = LibraryCodeMatchState::Matched;
    result.functionName = first->functionName;
    result.library = librarySame ? first->library : "Multiple agreeing catalog sources";
    result.variant = first->variant;
    result.abi = abiSame ? first->abi : "Multiple catalog ABI claims";
    result.provenance = first->provenance;
    result.sourceHash = sourceSame ? first->sourceHash : std::string{};
    result.matchedBytes = first->bytes.size();
    result.evidence = "Complete " + std::to_string(result.matchedBytes) + "-byte " +
        (first->mask.empty() || std::all_of(first->mask.begin(), first->mask.end(),
            [](uint8_t byte) { return byte == 0xff; }) ? "exact" : "relocation-masked") +
        " FILE body signature at function entry; " + result.library + "; " + result.abi + "; " + result.variant;
    if (result.candidateCount > 1) result.evidence += "; " + std::to_string(result.candidateCount) + " catalog entries agree on name";
    if (!result.provenance.empty()) result.evidence += "; " + result.provenance;
    if (!result.sourceHash.empty()) result.evidence += "; source " + result.sourceHash;
    return result;
}

std::vector<LibraryCodeSignature> BuiltinLibraryCodeSignatures() {
    std::vector<LibraryCodeSignature> signatures;
    for (Abi abi : {Abi::Cdecl, Abi::Win64, Abi::SystemV})
        for (Routine routine : {Routine::Memcpy, Routine::Memmove, Routine::Memset,
                Routine::Strlen, Routine::Strcmp, Routine::Memcmp})
            signatures.push_back(canonical(routine, abi));
    appendMsvcLibraryCodeSignatures(signatures);
    return signatures;
}

const LibraryCodeCatalog& BuiltinLibraryCodeCatalog() {
    static const LibraryCodeCatalog catalog(BuiltinLibraryCodeSignatures());
    return catalog;
}

} // namespace ds
