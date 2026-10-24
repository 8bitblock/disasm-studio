#pragma once

#include "Disasm/IDisassembler.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace ds {

inline constexpr size_t LibraryCodeMaxBodyBytes = 4096;
inline constexpr size_t LibraryCodeMaxSignatures = 4096;
inline constexpr size_t LibraryCodeMaxCatalogBytes = 16 * 1024 * 1024;

// A trusted catalog's complete, returning function body, starting at its entry.
// An empty mask means exact bytes. Otherwise mask bytes are FF (significant) or
// 00 (ignored relocation byte). Catalog authors must establish that ignored
// bytes cannot change the routine's meaning: this data-only matcher cannot
// prove instruction semantics or the provenance of user-provided signatures.
struct LibraryCodeSignature {
    Arch arch = Arch::X64;
    std::string functionName;
    std::string library;
    std::string variant;
    std::string abi = "unspecified";
    std::string provenance;
    std::string sourceHash;
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask;
};

// Returns an empty string when structural validation succeeds. This checks
// bounds, metadata, an exact four-byte entry anchor, significant-byte coverage,
// and an exact terminal x86 near return; it is not a semantic verifier.
std::string ValidateLibraryCodeSignature(const LibraryCodeSignature& signature);

enum class LibraryCodeMatchState : uint8_t { None, Matched, Ambiguous };

struct LibraryCodeMatch {
    LibraryCodeMatchState state = LibraryCodeMatchState::None;
    std::string functionName;
    std::string library;
    std::string variant;
    std::string abi;
    std::string provenance;
    std::string sourceHash;
    std::string evidence;
    size_t matchedBytes = 0;
    size_t candidateCount = 0;
    bool budgetExhausted = false;

    bool matched() const { return state == LibraryCodeMatchState::Matched; }
};

class LibraryCodeCatalog {
public:
    LibraryCodeCatalog() = default;
    explicit LibraryCodeCatalog(std::vector<LibraryCodeSignature> signatures);

    // fileBytes MUST begin at an independently discovered/analyst-approved
    // function entry and contain only contiguous FILE-backed bytes within its
    // entry chunk/section. This is not an arbitrary-offset scanner. A nonzero
    // estimated declaredSize is an upper bound; exactSize additionally requires
    // the catalog body to equal declaredSize. An unknown exact size never
    // matches. Trailing bytes beyond a complete estimated body are not evidence.
    // A supplied budget is shared across calls and charges candidate visits and
    // inspected bytes. Exhaustion suppresses any match from an unfinished
    // collision bucket. Different matched names are ambiguous; repeated entries
    // agreeing on the same name retain their count and catalog-source caveats.
    LibraryCodeMatch match(Arch arch, std::span<const uint8_t> fileBytes,
        uint64_t declaredSize = 0, bool exactSize = false,
        size_t* comparisonBudget = nullptr) const;

    const std::vector<LibraryCodeSignature>& signatures() const { return signatures_; }
    const std::vector<std::string>& errors() const { return errors_; }

private:
    std::vector<LibraryCodeSignature> signatures_;
    std::vector<std::string> errors_;
    std::unordered_map<uint64_t, std::vector<size_t>> entryIndex_;
};

// Finite scalar/REP bodies for six standard C routines: 18 independently
// authored x86 cdecl/Win64/x64 System V variants plus three exact Microsoft
// static-CRT object bodies with recorded provenance. A hit establishes body
// compatibility, never the target's compiler, CRT vendor or version.
std::vector<LibraryCodeSignature> BuiltinLibraryCodeSignatures();
const LibraryCodeCatalog& BuiltinLibraryCodeCatalog();

} // namespace ds
