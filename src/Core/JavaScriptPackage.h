#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ds {

enum class SourcePackageKind { Standalone, Directory, Asar };
// Kind is the filename classification. It selects highlighting and translation;
// content decides whether an entry is shown as text or as bytes.
enum class SourceEntryKind { JavaScript, TypeScript, Json, Html, Css, Text, Other };

struct SourceEntry {
    std::string path; // UTF-8, package-relative, forward slashes.
    uint64_t size = 0;
    uint64_t offset = 0; // Absolute archive offset; zero for ordinary files.
    SourceEntryKind kind = SourceEntryKind::Other;
    bool unpacked = false;
    bool link = false;
    bool readable = false;
    std::string limitation;
    uint64_t fileStamp = 0;
    uint64_t fileIdentity = 0;
};

struct SourcePackage {
    std::string path; // Canonical UTF-8 archive, standalone file or directory.
    std::string rootPath;
    std::string unpackedPath; // ASAR only: adjacent "<archive>.unpacked" directory, if present.
    std::string name;
    std::string entryPath;
    // package.json metadata, copied as text. Never executed or resolved.
    std::string version, description, productName, author, license, electronVersion;
    std::vector<std::pair<std::string, std::string>> dependencies; // bounded; name -> range
    bool dependenciesTruncated = false;
    SourcePackageKind kind = SourcePackageKind::Standalone;
    std::vector<SourceEntry> entries;
    std::vector<std::string> warnings;
    std::string error;
    bool cancelled = false;
    uint64_t fileSize = 0;
    uint64_t fileStamp = 0;
    uint64_t fileIdentity = 0;
    bool ok() const { return error.empty() && !cancelled; }
};

// How stored bytes became display text. Auto follows what Node/Electron do for
// scripts (UTF-8 with U+FFFD for invalid sequences) and honours byte-order marks.
enum class SourceTextEncoding { Auto, Utf8, Utf16Le, Utf16Be, Windows1252, Bytes };

struct SourceDecoding {
    SourceTextEncoding encoding = SourceTextEncoding::Utf8; // Never Auto after decoding.
    bool requested = false;   // The analyst chose this encoding instead of Auto.
    bool heuristic = false;   // Chosen from content statistics, not a BOM or strict validity.
    bool exact = true;        // Display text bytes are exactly the stored bytes.
    bool bom = false;         // A byte-order mark was present (kept for exact UTF-8).
    uint64_t replaced = 0;    // Invalid sequences shown as U+FFFD.
    uint64_t controls = 0;    // C0 controls other than tab/LF/CR/FF/VT/ESC.
    uint64_t nulBytes = 0;
    std::string format;       // Recognised binary container, e.g. "Windows PE image".
    std::string reason;       // Why content was shown as bytes, when it was.
};

struct SourceEntryRead {
    std::string text;  // Valid UTF-8 display text; empty when shown as bytes.
    std::string bytes; // Stored bytes, retained only when shown as bytes.
    SourceDecoding decoding;
    std::string error;
    bool cancelled = false;
    bool binary() const { return decoding.encoding == SourceTextEncoding::Bytes; }
    bool ok() const { return error.empty() && !cancelled; }
};

struct SourceReadOptions {
    SourceTextEncoding encoding = SourceTextEncoding::Auto;
};

using SourceCancel = std::function<bool()>;
inline constexpr uint64_t kSourceTextLimit = 16ull * 1024 * 1024;

// Cheap extension check only: does not inspect files or treat EXEs as source.
// Routes JavaScript, TypeScript, JSON, HTML, CSS and ASAR; plain text does not.
bool IsSourcePackagePath(const std::string& path);
const char* SourceEntryKindName(SourceEntryKind kind);
const char* SourceTextEncodingName(SourceTextEncoding encoding);
// One sentence describing a non-trivial decoding; empty for exact BOM-less UTF-8.
std::string DescribeSourceDecoding(const SourceDecoding& decoding);
// Recognised container magic only ("Windows PE image", "WebAssembly module", ...).
std::string IdentifySourceBinary(std::string_view bytes);

// Decode stored bytes for display. Never fails: content that is not text, or an
// explicit Bytes request, yields SourceTextEncoding::Bytes and an empty text.
// preferUtf8 keeps Auto on lossy UTF-8 (script semantics) instead of guessing
// Windows-1252 for legacy single-byte text.
SourceDecoding DecodeSourceBytes(std::string_view bytes, std::string& text,
                                 SourceTextEncoding requested = SourceTextEncoding::Auto,
                                 bool preferUtf8 = true);

// Bounded inspection. Never executes code, extracts archives or follows links;
// only SaveSourceEntry (below) writes, and only on an explicit analyst save. ASAR "unpacked" entries are read only from the adjacent .unpacked
// directory, confined and link-free, with identity captured at inspection.
// Cancellation is checked between reads.
SourcePackage LoadSourcePackage(const std::string& path, const SourceCancel& cancel = {});
SourceEntryRead ReadSourceEntry(const SourcePackage& package, size_t index,
                                const SourceCancel& cancel = {}, const SourceReadOptions& options = {});
// The confined on-disk file for an entry (directory, standalone or unpacked
// sidecar). Empty for bytes stored inside an archive or for links.
std::string SourceEntryDiskPath(const SourcePackage& package, size_t index);

// Printable runs from bytes: ASCII/UTF-8 and UTF-16LE. Offsets are stored-byte
// offsets. Bounded by maxStrings; truncated reports the bound.
struct SourceString {
    uint64_t offset = 0;
    uint32_t length = 0; // Stored bytes.
    bool wide = false;
    std::string text;    // UTF-8, at most 512 bytes.
};
struct SourceStringsResult {
    std::vector<SourceString> strings;
    bool truncated = false;
};
SourceStringsResult ExtractSourceStrings(std::string_view bytes, size_t minLength = 5,
                                         size_t maxStrings = 200'000, const SourceCancel& cancel = {});

// Literal package-wide search over decoded text (Auto decoding). Each needle is
// searched independently; hits record which needle matched. Binary entries are
// skipped. Bounded by hit, per-file and preview limits.
struct SourceSearchOptions {
    bool caseSensitive = false;
    size_t maxHits = 5000;
    size_t maxHitsPerEntry = 200;  // Per needle, per entry.
    size_t maxHitsPerNeedle = static_cast<size_t>(-1);
    size_t previewBytes = 160;
    std::atomic<size_t>* scannedEntries = nullptr; // Optional progress counter.
};
struct SourceSearchHit {
    size_t entry = 0;
    size_t needle = 0;
    uint64_t offset = 0; // Byte offset in the entry's Auto-decoded text.
    uint32_t line = 0;   // 1-based, counted on LF / CR / CRLF.
    std::string preview; // Valid UTF-8 slice of the hit's line.
};
struct SourceSearchResult {
    std::vector<SourceSearchHit> hits;
    std::vector<size_t> needleHits; // Count per needle, including hits past the bound.
    size_t entriesSearched = 0, entriesSkipped = 0;
    bool truncated = false;
    bool cancelled = false;
};
SourceSearchResult SearchSourcePackage(const SourcePackage& package, const std::vector<std::string>& needles,
                                       const SourceSearchOptions& options = {}, const SourceCancel& cancel = {});

// ---- Native string links -------------------------------------------------
// Literal occurrences of a source token in native bytes, as UTF-8/ASCII and as
// UTF-16LE. `whole` means the match is a complete NUL-delimited string, which is
// how names registered with N-API/V8/gin bindings are usually stored.
struct NativeStringHit {
    uint64_t offset = 0; // Byte offset in the searched image.
    bool wide = false;   // UTF-16LE encoding of the token.
    bool whole = false;
};
struct NativeStringSearch {
    std::vector<NativeStringHit> hits; // Whole-string matches first, then by offset.
    std::string pattern, widePattern;  // The exact bytes searched (wide is empty for invalid UTF-8).
    size_t total = 0;                  // Including hits past the bound.
    bool truncated = false;
    bool cancelled = false;
};
NativeStringSearch FindNativeString(std::string_view bytes, std::string_view needle, size_t maxHits = 256,
                                    const SourceCancel& cancel = {});
// Native images of the package that have a file on disk (directory packages and
// unpacked ASAR sidecars), identified from their headers, each searched for the
// token. Modules stored inside an archive have no file to open and are counted.
struct SourceNativeModuleHits {
    size_t entry = 0;
    std::string diskPath, format;
    NativeStringSearch search;
    std::string error;
};
struct SourceNativeSearch {
    std::vector<SourceNativeModuleHits> modules; // Every inspected module, hit or not.
    size_t archivedModules = 0, oversizedModules = 0;
    bool cancelled = false;
};
SourceNativeSearch SearchSourceNativeModules(const SourcePackage& package, std::string_view needle,
                                             size_t maxHitsPerModule = 256, const SourceCancel& cancel = {});

// ---- Editing --------------------------------------------------------------
// Edits replace one entry's stored bytes. Text is written back in the encoding
// it was decoded from (BOMs kept), so unedited bytes are preserved exactly.
// A lossy decode (U+FFFD replacements) is refused unless allowLossy is set.
bool SourceDecodingLossless(const SourceDecoding& decoding);
struct SourceEncodeResult {
    std::string bytes;
    std::string error;
    bool ok() const { return error.empty(); }
};
SourceEncodeResult EncodeSourceText(std::string_view text, const SourceDecoding& decoding, bool allowLossy = false);

// Loose files (directories, single files, unpacked sidecars) are replaced
// atomically. An archived entry rewrites the ASAR: later offsets move, the
// entry's size and SHA-256 integrity metadata are recomputed, and the result is
// installed atomically. A sidecar whose size or integrity changes also gets its
// archive header updated. The first save of each file keeps the original as
// "<file>.disasm-backup"; existing backups are never replaced. Files that
// changed since inspection are refused.
struct SourceSaveResult {
    std::string error;
    std::string path;              // File that now holds the edit.
    std::string archivePath;       // Archive whose header was rewritten, if any.
    std::vector<std::string> backups;       // Created by this save.
    std::vector<std::string> keptBackups;   // Already present; left untouched.
    std::string oldHeaderSha256, newHeaderSha256; // ASAR header (Electron integrity input).
    bool integrityUpdated = false;
    uint64_t bytesWritten = 0;
    bool ok() const { return error.empty(); }
};
SourceSaveResult SaveSourceEntry(const SourcePackage& package, size_t index, std::string_view bytes,
                                 const SourceCancel& cancel = {});
// Lowercase hex SHA-256 (ASAR integrity uses this form).
std::string SourceSha256(std::string_view bytes);

} // namespace ds
