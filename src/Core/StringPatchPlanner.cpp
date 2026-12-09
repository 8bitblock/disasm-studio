#include "StringPatchPlanner.h"

#include <algorithm>
#include <cctype>
#include <cstdio>

namespace ds {
namespace {

bool isPrintableAsciiByte(uint8_t b) noexcept {
    return (b >= 0x20u && b <= 0x7Eu) || b == '\t' || b == '\r' || b == '\n';
}

int hexNibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

const Section* findContainingSection(const BinaryFile& binary, uint64_t va) noexcept {
    const uint64_t base = binary.imageBase();
    for (const auto& sec : binary.sections()) {
        const uint64_t secStart = base + sec.virtualAddress;
        const uint64_t span = std::max<uint64_t>(sec.virtualSize, sec.rawSize);
        if (span == 0) continue;
        if (va >= secStart && va < secStart + span) {
            return &sec;
        }
    }
    return nullptr;
}

void appendUtf8CodePoint(uint32_t cp, std::string& out) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | ((cp >> 6) & 0x1Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | ((cp >> 12) & 0x0Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | ((cp >> 18) & 0x07u)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

std::vector<uint8_t> encodeUtf8ToUtf16LE(const std::string& utf8) {
    std::vector<uint8_t> out;
    out.reserve(utf8.size() * 2);
    size_t i = 0;
    while (i < utf8.size()) {
        const uint8_t c0 = static_cast<uint8_t>(utf8[i]);
        uint32_t cp = 0;
        if ((c0 & 0x80u) == 0) {
            cp = c0;
            ++i;
        } else if ((c0 & 0xE0u) == 0xC0u && i + 1 < utf8.size()) {
            cp = ((c0 & 0x1Fu) << 6) | (static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((c0 & 0xF0u) == 0xE0u && i + 2 < utf8.size()) {
            cp = ((c0 & 0x0Fu) << 12) |
                 ((static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((c0 & 0xF8u) == 0xF0u && i + 3 < utf8.size()) {
            cp = ((c0 & 0x07u) << 18) |
                 ((static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(utf8[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            cp = c0;
            ++i;
        }

        if (cp <= 0xFFFFu) {
            out.push_back(static_cast<uint8_t>(cp & 0xFFu));
            out.push_back(static_cast<uint8_t>((cp >> 8) & 0xFFu));
        } else {
            cp -= 0x10000u;
            const uint16_t hi = static_cast<uint16_t>(0xD800u | ((cp >> 10) & 0x3FFu));
            const uint16_t lo = static_cast<uint16_t>(0xDC00u | (cp & 0x3FFu));
            out.push_back(static_cast<uint8_t>(hi & 0xFFu));
            out.push_back(static_cast<uint8_t>((hi >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>(lo & 0xFFu));
            out.push_back(static_cast<uint8_t>((lo >> 8) & 0xFFu));
        }
    }
    return out;
}

} // namespace

std::string EscapeStringForPatchDraft(const std::string& utf8Text) {
    std::string out;
    out.reserve(utf8Text.size() + 8);
    for (unsigned char c : utf8Text) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"':  out += "\\\""; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        case '\0': out += "\\0";  break;
        default:
            if (c >= 0x20u && c <= 0x7Eu) {
                out.push_back(static_cast<char>(c));
            } else {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\x%02X", static_cast<unsigned>(c));
                out += buf;
            }
            break;
        }
    }
    return out;
}

bool UnescapeStringPatchDraft(
    const std::string& draft,
    std::string& outRawBytes,
    std::string& outError) {
    outRawBytes.clear();
    outError.clear();
    outRawBytes.reserve(draft.size());

    for (size_t i = 0; i < draft.size(); ++i) {
        const char c = draft[i];
        if (c != '\\') {
            outRawBytes.push_back(c);
            continue;
        }
        if (i + 1 >= draft.size()) {
            outError = "Trailing backslash in string literal.";
            return false;
        }
        const char esc = draft[++i];
        switch (esc) {
        case '\\': outRawBytes.push_back('\\'); break;
        case '"':  outRawBytes.push_back('"');  break;
        case '\'': outRawBytes.push_back('\''); break;
        case 'n':  outRawBytes.push_back('\n'); break;
        case 'r':  outRawBytes.push_back('\r'); break;
        case 't':  outRawBytes.push_back('\t'); break;
        case '0':  outRawBytes.push_back('\0'); break;
        case 'x':
        case 'X': {
            if (i + 2 >= draft.size()) {
                outError = "Incomplete \\xHH hex escape sequence.";
                return false;
            }
            const int hi = hexNibble(draft[i + 1]);
            const int lo = hexNibble(draft[i + 2]);
            if (hi < 0 || lo < 0) {
                outError = "Invalid hex digit in \\xHH escape sequence.";
                return false;
            }
            outRawBytes.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
            break;
        }
        default:
            outRawBytes.push_back(esc);
            break;
        }
    }
    return true;
}

DetectedStringSlot DetectStaticStringSpan(
    const BinaryFile& binary,
    uint64_t targetVA,
    size_t maxScanBytes) {
    DetectedStringSlot slot;
    slot.targetVA = targetVA;
    if (!binary.loaded() || maxScanBytes == 0) return slot;

    size_t targetAvail = 0;
    const uint8_t* targetPtr = binary.ptrFromVA(targetVA, targetAvail);
    if (!targetPtr || targetAvail == 0) return slot;

    const Section* sec = findContainingSection(binary, targetVA);
    uint64_t sectionStartVA = binary.imageBase();
    uint64_t sectionEndVA = targetVA + targetAvail;
    if (sec) {
        slot.sectionName = sec->name;
        slot.inExecutableSection = sec->executable;
        sectionStartVA = binary.imageBase() + sec->virtualAddress;
        const uint64_t secSpan = std::max<uint64_t>(sec->virtualSize, sec->rawSize);
        if (secSpan > 0) {
            sectionEndVA = std::min<uint64_t>(sectionEndVA, sectionStartVA + secSpan);
        }
    }
    if (targetVA >= sectionEndVA) return slot;

    // Determine how far back within the same mapped buffer we can safely inspect
    // when the user clicked an interior character of a string.
    uint64_t walkStartVA = targetVA;
    const size_t maxBack = static_cast<size_t>(
        std::min<uint64_t>(targetVA - sectionStartVA, std::min<size_t>(maxScanBytes, 256)));

    // Check UTF-16LE candidate first when bytes alternate printable ASCII + 0x00.
    const size_t availInSec = static_cast<size_t>(
        std::min<uint64_t>(targetAvail, sectionEndVA - targetVA));

    bool looksUtf16 = false;
    uint64_t utf16BaseVA = targetVA;
    // Align if user clicked the high 0x00 byte of a UTF-16LE ASCII char.
    if (targetPtr[0] == 0x00u && targetVA > sectionStartVA) {
        size_t prevAvail = 0;
        const uint8_t* prevPtr = binary.ptrFromVA(targetVA - 1, prevAvail);
        if (prevPtr && prevAvail >= 2 && isPrintableAsciiByte(prevPtr[0]) && prevPtr[1] == 0x00u) {
            utf16BaseVA = targetVA - 1;
        }
    }
    {
        size_t uAvail = 0;
        const uint8_t* uPtr = binary.ptrFromVA(utf16BaseVA, uAvail);
        if (uPtr && uAvail >= 4 && isPrintableAsciiByte(uPtr[0]) && uPtr[1] == 0x00u &&
            ((isPrintableAsciiByte(uPtr[2]) && uPtr[3] == 0x00u) || (uPtr[2] == 0x00u && uPtr[3] == 0x00u))) {
            looksUtf16 = true;
        }
    }

    if (looksUtf16) {
        uint64_t startVA = utf16BaseVA;
        size_t backSteps = 0;
        while (startVA >= sectionStartVA + 2 && backSteps + 2 <= maxBack) {
            size_t pAvail = 0;
            const uint8_t* p = binary.ptrFromVA(startVA - 2, pAvail);
            if (!p || pAvail < 2 || !isPrintableAsciiByte(p[0]) || p[1] != 0x00u) break;
            startVA -= 2;
            backSteps += 2;
        }
        size_t sAvail = 0;
        const uint8_t* sPtr = binary.ptrFromVA(startVA, sAvail);
        if (sPtr && sAvail >= 2) {
            const size_t bound = std::min<size_t>(
                sAvail,
                static_cast<size_t>(std::min<uint64_t>(maxScanBytes, sectionEndVA - startVA)));
            size_t payload = 0;
            std::string utf8;
            while (payload + 1 < bound) {
                const uint16_t ch = static_cast<uint16_t>(sPtr[payload]) |
                                    (static_cast<uint16_t>(sPtr[payload + 1]) << 8);
                if (ch == 0) break;
                if (ch < 0x20u && ch != '\t' && ch != '\r' && ch != '\n') break;
                if (ch >= 0xD800u && ch <= 0xDFFFu) break;
                appendUtf8CodePoint(ch, utf8);
                payload += 2;
            }
            if (payload >= 4) {
                const bool hasNull = (payload + 1 < bound && sPtr[payload] == 0 && sPtr[payload + 1] == 0);
                size_t cap = payload + (hasNull ? 2 : 0);
                // Absorb trailing contiguous UTF-16LE zero padding up to 16 bytes
                // (alignment slack) without swallowing unrelated adjacent data.
                size_t extraZeros = 0;
                while (hasNull && cap + 1 < bound && extraZeros < 16 &&
                       sPtr[cap] == 0x00u && sPtr[cap + 1] == 0x00u) {
                    cap += 2;
                    extraZeros += 2;
                }
                slot.found = true;
                slot.encoding = StringPatchEncoding::Utf16LE;
                slot.startVA = startVA;
                slot.payloadBytes = payload;
                slot.hasNullTerminator = hasNull;
                slot.slotCapacityBytes = cap;
                slot.maxFileBackedBytes = bound;
                slot.decodedUtf8 = std::move(utf8);
                slot.escapedDraft = EscapeStringForPatchDraft(slot.decodedUtf8);
                slot.currentSlotBytes.assign(sPtr, sPtr + cap);
                return slot;
            }
        }
    }

    // ASCII / UTF-8 detection.
    if (isPrintableAsciiByte(targetPtr[0])) {
        walkStartVA = targetVA;
        size_t back = 0;
        while (walkStartVA > sectionStartVA && back < maxBack) {
            size_t pAvail = 0;
            const uint8_t* p = binary.ptrFromVA(walkStartVA - 1, pAvail);
            if (!p || pAvail == 0 || !isPrintableAsciiByte(p[0])) break;
            --walkStartVA;
            ++back;
        }
    }

    size_t sAvail = 0;
    const uint8_t* sPtr = binary.ptrFromVA(walkStartVA, sAvail);
    if (!sPtr || sAvail == 0) return slot;

    const size_t bound = std::min<size_t>(
        sAvail,
        static_cast<size_t>(std::min<uint64_t>(maxScanBytes, sectionEndVA - walkStartVA)));

    size_t payload = 0;
    while (payload < bound && isPrintableAsciiByte(sPtr[payload])) {
        ++payload;
    }

    if (payload == 0) {
        // Still populate maxFileBackedBytes so the analyst can write a fresh string
        // into an existing NUL/data buffer if desired.
        slot.startVA = targetVA;
        slot.maxFileBackedBytes = availInSec;
        size_t zeroRun = 0;
        while (zeroRun < availInSec && zeroRun < maxScanBytes && targetPtr[zeroRun] == 0x00u) {
            ++zeroRun;
        }
        if (zeroRun >= 2) {
            slot.found = true;
            slot.encoding = StringPatchEncoding::AsciiUtf8;
            slot.payloadBytes = 0;
            slot.hasNullTerminator = true;
            slot.slotCapacityBytes = zeroRun;
            slot.currentSlotBytes.assign(targetPtr, targetPtr + zeroRun);
        }
        return slot;
    }

    const bool hasNull = (payload < bound && sPtr[payload] == 0x00u);
    size_t cap = payload + (hasNull ? 1 : 0);
    // Include alignment NUL padding (up to 8 bytes) only when not immediately
    // followed by another printable string character at the single-NUL boundary.
    // Wait: keeping slotCapacityBytes equal to payload + 1 (exact original string +
    // its NUL terminator, plus any multi-NUL alignment padding where 2+ NULs exist)
    // guarantees we never clobber the next string in a packed string table!
    if (hasNull) {
        size_t nulRun = 0;
        while (payload + nulRun < bound && sPtr[payload + nulRun] == 0x00u && nulRun < 32) {
            ++nulRun;
        }
        // Always reserve at least 1 NUL before any following non-zero byte.
        // If there are multiple NULs (alignment padding), all of them belong to this slot.
        cap = payload + nulRun;
    }

    slot.found = true;
    slot.encoding = StringPatchEncoding::AsciiUtf8;
    slot.startVA = walkStartVA;
    slot.payloadBytes = payload;
    slot.hasNullTerminator = hasNull;
    slot.slotCapacityBytes = cap;
    slot.maxFileBackedBytes = bound;
    slot.decodedUtf8.assign(reinterpret_cast<const char*>(sPtr), payload);
    slot.escapedDraft = EscapeStringForPatchDraft(slot.decodedUtf8);
    slot.currentSlotBytes.assign(sPtr, sPtr + cap);
    return slot;
}

StringPatchPlanResult PlanStringLiteralPatch(
    const BinaryFile& binary,
    const StringPatchPlanRequest& request) {
    StringPatchPlanResult res;
    res.patchVA = request.startVA;

    if (!binary.loaded()) {
        res.error = "No binary image is loaded.";
        return res;
    }

    size_t avail = 0;
    const uint8_t* ptr = binary.ptrFromVA(request.startVA, avail);
    if (!ptr || avail == 0) {
        res.error = "Target virtual address is not file-backed.";
        return res;
    }

    std::string rawText = request.replacementText;
    if (request.parseEscapeSequences) {
        std::string escErr;
        if (!UnescapeStringPatchDraft(request.replacementText, rawText, escErr)) {
            res.error = escErr;
            return res;
        }
    }

    std::vector<uint8_t> encoded;
    if (request.encoding == StringPatchEncoding::Utf16LE) {
        encoded = encodeUtf8ToUtf16LE(rawText);
    } else {
        encoded.assign(rawText.begin(), rawText.end());
    }

    const size_t termBytes =
        (request.nullPolicy == StringPatchNullPolicy::ExactNoNull)
            ? 0
            : (request.encoding == StringPatchEncoding::Utf16LE ? 2 : 1);

    const size_t requiredBytes = encoded.size() + termBytes;
    if (requiredBytes == 0) {
        res.error = "Replacement byte span cannot be empty (enable NUL termination or enter at least 1 byte).";
        return res;
    }

    const Section* sec = findContainingSection(binary, request.startVA);
    size_t maxBacked = avail;
    if (sec) {
        const uint64_t secEnd = binary.imageBase() + sec->virtualAddress +
                                std::max<uint64_t>(sec->virtualSize, sec->rawSize);
        if (secEnd > request.startVA) {
            maxBacked = std::min<size_t>(maxBacked, static_cast<size_t>(secEnd - request.startVA));
        }
    }

    size_t effectiveCap = request.slotCapacityBytes;
    if (effectiveCap == 0) {
        const auto detected = DetectStaticStringSpan(binary, request.startVA);
        if (detected.found && detected.startVA == request.startVA && detected.slotCapacityBytes > 0) {
            effectiveCap = detected.slotCapacityBytes;
        } else {
            effectiveCap = std::min<size_t>(requiredBytes, maxBacked);
        }
    }

    if (requiredBytes > maxBacked) {
        res.error = "Replacement string (" + std::to_string(requiredBytes) +
                    " bytes incl. terminator) exceeds file-backed section bounds (" +
                    std::to_string(maxBacked) + " bytes).";
        return res;
    }

    if (!request.allowOverflowIntoFileBackedSpan && requiredBytes > effectiveCap) {
        const size_t maxCharsHint =
            (effectiveCap >= termBytes)
                ? ((effectiveCap - termBytes) / (request.encoding == StringPatchEncoding::Utf16LE ? 2 : 1))
                : 0;
        res.error = "String exceeds safe in-place slot capacity (" +
                    std::to_string(requiredBytes) + " > " + std::to_string(effectiveCap) +
                    " bytes; max " + std::to_string(maxCharsHint) +
                    " chars with NUL terminator). Shorten the string or explicitly allow adjacent overwrite.";
        return res;
    }

    size_t totalPatchSpan = requiredBytes;
    size_t zeroPad = 0;
    if (request.nullPolicy == StringPatchNullPolicy::NullAndZeroFill && effectiveCap > requiredBytes) {
        const size_t targetSpan = std::min<size_t>(effectiveCap, maxBacked);
        zeroPad = targetSpan - requiredBytes;
        totalPatchSpan = targetSpan;
    }

    if (!binary.canWriteImage(request.startVA, totalPatchSpan)) {
        res.error = "Complete replacement span is not writable in the file-backed image.";
        return res;
    }

    res.patchedBytes.reserve(totalPatchSpan);
    res.patchedBytes.insert(res.patchedBytes.end(), encoded.begin(), encoded.end());
    res.patchedBytes.insert(res.patchedBytes.end(), termBytes, 0x00u);
    res.patchedBytes.insert(res.patchedBytes.end(), zeroPad, 0x00u);

    res.originalBytes.assign(ptr, ptr + totalPatchSpan);
    res.encodedPayloadBytes = encoded.size();
    res.terminatorBytes = termBytes;
    res.zeroPadBytes = zeroPad;

    if (sec && sec->executable) {
        res.warning = "Target address resides in an executable section (" + sec->name +
                      "). Zero-fill (0x00) is applied for data safety; verify this address is not live code.";
    } else if (request.allowOverflowIntoFileBackedSpan && requiredBytes > effectiveCap) {
        res.warning = "String overflows original detected slot (" + std::to_string(effectiveCap) +
                      " bytes) by " + std::to_string(requiredBytes - effectiveCap) +
                      " bytes into adjacent data.";
    }

    res.ok = true;
    return res;
}

std::string FormatDataPreviewString(
    const uint8_t* data,
    size_t avail,
    size_t maxChars) {
    if (!data || avail == 0 || maxChars == 0) return {};

    // UTF-16LE quick check
    if (avail >= 4 && isPrintableAsciiByte(data[0]) && data[1] == 0x00u &&
        ((isPrintableAsciiByte(data[2]) && data[3] == 0x00u) || (data[2] == 0x00u && data[3] == 0x00u))) {
        std::string out = "L\"";
        size_t chars = 0;
        size_t off = 0;
        bool terminated = false;
        while (off + 1 < avail && chars < maxChars) {
            const uint16_t ch = static_cast<uint16_t>(data[off]) |
                                (static_cast<uint16_t>(data[off + 1]) << 8);
            if (ch == 0) {
                terminated = true;
                break;
            }
            if (ch < 0x20u || ch > 0x7Eu) break;
            if (ch == '"' || ch == '\\') out.push_back('\\');
            out.push_back(static_cast<char>(ch));
            off += 2;
            ++chars;
        }
        out.push_back('"');
        if (!terminated && off + 1 < avail && chars >= maxChars) out += "...";
        return out;
    }

    if (isPrintableAsciiByte(data[0])) {
        std::string raw;
        size_t off = 0;
        bool terminated = false;
        while (off < avail && raw.size() < maxChars) {
            if (data[off] == 0x00u) {
                terminated = true;
                break;
            }
            if (!isPrintableAsciiByte(data[off])) break;
            raw.push_back(static_cast<char>(data[off]));
            ++off;
        }
        if (raw.size() >= 2 || (raw.size() == 1 && terminated)) {
            std::string out = "\"";
            out += EscapeStringForPatchDraft(raw);
            out.push_back('"');
            if (!terminated && off < avail && raw.size() >= maxChars) out += "...";
            return out;
        }
    }
    return {};
}

} // namespace ds
