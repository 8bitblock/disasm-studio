#pragma once
//
// StringPatchPlanner.h
// Safe string-literal & data-span patch planner for DisasmStudio.
//
// Guarantees:
//  - Detects file-backed ASCII/UTF-8 and UTF-16LE NUL-terminated string slots
//    around a target VA without ever reading past the mapped section/span.
//  - Encodes replacement literals with C escape sequences (\n, \r, \t, \0, \\,
//    \", \xHH) and zero-fills trailing bytes with 0x00 (NEVER 0x90 x86 NOPs!).
//  - Enforces bounded slot capacity unless the analyst explicitly unlocks
//    file-backed overflow into trailing slack bytes.
//
// Pure C++20 Foundation module: zero Win32, filesystem, or UI dependencies.
//
#include "BinaryFile.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ds {

enum class StringPatchEncoding : uint8_t {
    AsciiUtf8 = 0,
    Utf16LE = 1,
};

enum class StringPatchNullPolicy : uint8_t {
    // Write encoded text, NUL terminator (1 byte for UTF-8, 2 bytes for UTF-16LE),
    // and zero-fill (0x00) the remaining detected slot bytes. Default & safest.
    NullAndZeroFill = 0,
    // Write encoded text + NUL terminator and preserve existing tail bytes in slot.
    NullPreserveTail = 1,
    // Write exact encoded text bytes without appending a NUL terminator.
    ExactNoNull = 2,
};

struct DetectedStringSlot {
    bool found = false;
    StringPatchEncoding encoding = StringPatchEncoding::AsciiUtf8;
    uint64_t startVA = 0;
    uint64_t targetVA = 0;
    // Byte length of the string characters (excluding NUL terminator).
    size_t payloadBytes = 0;
    // Total safe in-place slot capacity including the original NUL terminator
    // and any contiguous trailing NUL padding (capped to section/file bounds).
    size_t slotCapacityBytes = 0;
    // Maximum file-backed writable span starting at startVA within the same section.
    size_t maxFileBackedBytes = 0;
    bool hasNullTerminator = false;
    bool inExecutableSection = false;
    std::string sectionName;
    // Decoded UTF-8 text of the current string at startVA.
    std::string decodedUtf8;
    // Escaped representation suitable for single-line UI text input.
    std::string escapedDraft;
    std::vector<uint8_t> currentSlotBytes;
};

struct StringPatchPlanRequest {
    uint64_t startVA = 0;
    std::string replacementText;
    bool parseEscapeSequences = true;
    StringPatchEncoding encoding = StringPatchEncoding::AsciiUtf8;
    StringPatchNullPolicy nullPolicy = StringPatchNullPolicy::NullAndZeroFill;
    // Authoritative slot capacity (typically DetectedStringSlot::slotCapacityBytes).
    size_t slotCapacityBytes = 0;
    // Allow writing beyond slotCapacityBytes up to maxFileBackedBytes.
    bool allowOverflowIntoFileBackedSpan = false;
};

struct StringPatchPlanResult {
    bool ok = false;
    std::string error;
    std::string warning;
    uint64_t patchVA = 0;
    size_t encodedPayloadBytes = 0;
    size_t terminatorBytes = 0;
    size_t zeroPadBytes = 0;
    std::vector<uint8_t> originalBytes;
    std::vector<uint8_t> patchedBytes;
};

std::string EscapeStringForPatchDraft(const std::string& utf8Text);

bool UnescapeStringPatchDraft(
    const std::string& draft,
    std::string& outRawBytes,
    std::string& outError);

DetectedStringSlot DetectStaticStringSpan(
    const BinaryFile& binary,
    uint64_t targetVA,
    size_t maxScanBytes = 2048);

StringPatchPlanResult PlanStringLiteralPatch(
    const BinaryFile& binary,
    const StringPatchPlanRequest& request);

// Formats a safe, printable data-preview line for non-instruction data/string rows.
std::string FormatDataPreviewString(
    const uint8_t* data,
    size_t avail,
    size_t maxChars = 64);

} // namespace ds
