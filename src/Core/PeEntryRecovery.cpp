#include "PeEntryRecovery.h"

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace ds {
namespace {

constexpr size_t kMaxImageBytes = 512u * 1024u * 1024u;
constexpr size_t kMaxRuntimeFunctions = 262144;
constexpr uint32_t kExecutable = 0x20000000u;
constexpr uint64_t kDefaultCookie = 0x2b992ddfa232ull;

template<class T>
bool read(const std::vector<uint8_t>& bytes, uint64_t offset, T& value) {
    if (offset > bytes.size() || sizeof(T) > bytes.size() - offset) return false;
    std::memcpy(&value, bytes.data() + static_cast<size_t>(offset), sizeof(T));
    return true;
}

struct Section {
    uint32_t begin = 0;
    uint64_t end = 0;
    bool executable = false;
};

struct Function {
    uint32_t begin = 0, end = 0, unwind = 0, record = 0;
};

struct Image {
    uint64_t base = 0;
    uint32_t size = 0, loadConfig = 0, cookie = 0, table = 0, tableSize = 0;
    std::vector<Section> sections;
    std::vector<Function> functions;
};

bool owned(const Image& image, uint64_t start, uint64_t size, bool executable = false) {
    if (!size || start >= image.size || size > image.size - start) return false;
    for (const auto& section : image.sections)
        if (start >= section.begin && start < section.end && size <= section.end - start &&
            (!executable || section.executable)) return true;
    return false;
}

bool interrupted(const std::function<bool()>& cancelled, PeEntryRecoveryResult& result) {
    if (!cancelled || !cancelled()) return false;
    result.cancelled = true;
    result.candidates.clear();
    result.diagnostics.push_back("Entry-candidate recovery was cancelled; no candidate was published.");
    return true;
}

bool parse(const std::vector<uint8_t>& bytes, const PeEntryRecoveryOptions& options,
           Image& image, PeEntryRecoveryResult& result,
           const std::function<bool()>& cancelled) {
    uint16_t mz = 0, machine = 0, count = 0, optionalSize = 0, magic = 0;
    uint32_t nt = 0, signature = 0, headers = 0, directoryCount = 0;
    if (!read(bytes, 0, mz) || mz != 0x5a4d || !read(bytes, 0x3c, nt) ||
        !read(bytes, nt, signature) || signature != 0x4550 ||
        !read(bytes, uint64_t(nt) + 4, machine) || machine != 0x8664 ||
        !read(bytes, uint64_t(nt) + 6, count) || !count || count > 96 ||
        !read(bytes, uint64_t(nt) + 20, optionalSize) || optionalSize < 200) {
        result.diagnostics.push_back("A complete x64 PE header is required for this CRT recognizer.");
        return false;
    }
    const uint64_t optional = uint64_t(nt) + 24;
    const uint64_t sectionTable = optional + optionalSize;
    if (!read(bytes, optional, magic) || magic != 0x20b ||
        !read(bytes, optional + 24, image.base) ||
        !read(bytes, optional + 56, image.size) ||
        !read(bytes, optional + 60, headers) ||
        !read(bytes, optional + 108, directoryCount) || directoryCount <= 10 ||
        !image.size || image.size > options.maxImageBytes || image.size > bytes.size() ||
        headers > image.size || sectionTable + uint64_t(count) * 40 > headers ||
        !read(bytes, optional + 112 + 3 * 8, image.table) ||
        !read(bytes, optional + 116 + 3 * 8, image.tableSize) ||
        !read(bytes, optional + 112 + 10 * 8, image.loadConfig)) {
        result.diagnostics.push_back("Mapped PE headers, image extent, or required directories are incomplete.");
        return false;
    }
    for (uint16_t i = 0; i < count; ++i) {
        const uint64_t offset = sectionTable + uint64_t(i) * 40;
        uint32_t virtualSize = 0, rawSize = 0, flags = 0;
        Section section;
        if (!read(bytes, offset + 8, virtualSize) || !read(bytes, offset + 12, section.begin) ||
            !read(bytes, offset + 16, rawSize) || !read(bytes, offset + 36, flags)) return false;
        const uint64_t span = std::max(virtualSize, rawSize);
        if (!span) continue;
        section.end = uint64_t(section.begin) + span;
        section.executable = (flags & kExecutable) != 0;
        if (section.begin < headers || section.end > image.size) {
            result.diagnostics.push_back("A section is not contained in the mapped PE image.");
            return false;
        }
        image.sections.push_back(section);
    }
    std::sort(image.sections.begin(), image.sections.end(), [](const Section& a, const Section& b) {
        return a.begin < b.begin;
    });
    for (size_t i = 1; i < image.sections.size(); ++i) {
        if (image.sections[i].begin < image.sections[i - 1].end) {
            result.diagnostics.push_back("Overlapping mapped sections make entry ownership ambiguous.");
            return false;
        }
    }

    uint32_t directorySize = 0, declaredSize = 0;
    uint64_t cookieVa = 0;
    if (!read(bytes, optional + 116 + 10 * 8, directorySize) || directorySize < 96 ||
        !owned(image, image.loadConfig, directorySize) ||
        !read(bytes, image.loadConfig, declaredSize) || declaredSize < 96 || declaredSize > directorySize ||
        !read(bytes, uint64_t(image.loadConfig) + 88, cookieVa) || cookieVa < image.base ||
        cookieVa - image.base > UINT32_MAX || !owned(image, cookieVa - image.base, 8)) {
        result.diagnostics.push_back("The load-config security-cookie pointer is absent, incomplete, or unowned.");
        return false;
    }
    image.cookie = static_cast<uint32_t>(cookieVa - image.base);
    if (!image.tableSize || image.tableSize % 12 || !owned(image, image.table, image.tableSize)) {
        result.diagnostics.push_back("The active runtime-function directory is missing or incomplete.");
        return false;
    }
    const size_t functions = image.tableSize / 12;
    if (functions > options.maxRuntimeFunctions) {
        result.truncated = true;
        result.diagnostics.push_back("The runtime-function directory exceeds the configured scan cap.");
        return false;
    }
    image.functions.reserve(functions);
    for (size_t i = 0; i < functions; ++i) {
        if ((i & 255u) == 0 && interrupted(cancelled, result)) return false;
        Function function;
        function.record = image.table + static_cast<uint32_t>(i * 12);
        if (!read(bytes, function.record, function.begin) ||
            !read(bytes, uint64_t(function.record) + 4, function.end) ||
            !read(bytes, uint64_t(function.record) + 8, function.unwind) ||
            function.end <= function.begin ||
            !owned(image, function.begin, function.end - function.begin, true) ||
            !owned(image, function.unwind & ~3u, 4) ||
            (!image.functions.empty() && function.begin < image.functions.back().end)) {
            result.diagnostics.push_back("The active runtime-function directory is invalid, unordered, or overlapping.");
            return false;
        }
        image.functions.push_back(function);
    }
    return true;
}

const Function* functionAt(const Image& image, uint32_t rva) {
    const auto it = std::lower_bound(image.functions.begin(), image.functions.end(), rva,
        [](const Function& function, uint32_t address) { return function.begin < address; });
    return it != image.functions.end() && it->begin == rva ? &*it : nullptr;
}

bool directUnwind(const std::vector<uint8_t>& bytes, const Image& image, const Function& function) {
    // Chained/indirect entries are valid PE constructs, but outside this narrow
    // entry recognizer. Do not silently treat their record as direct evidence.
    if (function.unwind & 3u) return false;
    const uint8_t versionFlags = bytes[function.unwind];
    const unsigned version = versionFlags & 7u, flags = versionFlags >> 3;
    if ((version != 1 && version != 2) || (flags & ~3u)) return false;
    const uint64_t slots = bytes[function.unwind + 2];
    const uint64_t size = 4 + ((slots + 1) & ~1ull) * 2 + (flags ? 4 : 0);
    return owned(image, function.unwind, size) &&
           bytes[function.unwind + 1] <= function.end - function.begin;
}

template<size_t N>
bool matches(const std::vector<uint8_t>& bytes, uint32_t rva, const uint8_t (&pattern)[N]) {
    return rva <= bytes.size() && N <= bytes.size() - rva &&
           std::memcmp(bytes.data() + rva, pattern, N) == 0;
}

bool relative(const std::vector<uint8_t>& bytes, uint32_t displacementRva,
              uint32_t nextRva, uint32_t& destination) {
    int32_t delta = 0;
    if (!read(bytes, displacementRva, delta)) return false;
    const int64_t target = int64_t(nextRva) + delta;
    if (target < 0 || target > UINT32_MAX) return false;
    destination = static_cast<uint32_t>(target);
    return true;
}

std::string hex(uint32_t value) {
    std::ostringstream out;
    out << "0x" << std::hex << std::uppercase << value;
    return out.str();
}

void recognizeFollowOnMain(const std::vector<uint8_t>& bytes, const Image& image,
                           const Function& crt, PeEntryCandidate& candidate) {
    // Standard MSVC x64 UCRT invoke_main() inside __scrt_common_main_seh:
    //   call _get_initial_{narrow,wide}_environment; mov rdi, rax
    //   call __p___{argv,wargv}; mov rbx, [rax]
    //   call __p___argc; mov r8, rdi; mov rdx, rbx; mov ecx, [rax]; call main; mov ebx, eax
    const uint32_t crtSpan = crt.end - crt.begin;
    if (crtSpan < 64 || crtSpan > 1024) return;
    uint32_t foundMain = 0;
    for (uint32_t off = 33; off + 36 <= crtSpan; ++off) {
        const uint32_t at = crt.begin + off;
        if (bytes[at] != 0xe8 ||
            bytes[at + 5] != 0x48 || bytes[at + 6] != 0x8b || bytes[at + 7] != 0xf8 ||
            bytes[at + 8] != 0xe8 ||
            bytes[at + 13] != 0x48 || bytes[at + 14] != 0x8b || bytes[at + 15] != 0x18 ||
            bytes[at + 16] != 0xe8 ||
            bytes[at + 21] != 0x4c || bytes[at + 22] != 0x8b || bytes[at + 23] != 0xc7 ||
            bytes[at + 24] != 0x48 || bytes[at + 25] != 0x8b || bytes[at + 26] != 0xd3 ||
            bytes[at + 27] != 0x8b || bytes[at + 28] != 0x08 ||
            bytes[at + 29] != 0xe8) continue;
        const bool savesIntResult =
            (bytes[at + 34] == 0x8b && bytes[at + 35] == 0xd8) ||
            (at + 37 <= crt.end && bytes[at + 34] == 0x48 && bytes[at + 35] == 0x63 && bytes[at + 36] == 0xd8);
        if (!savesIntResult) continue;
        uint32_t target = 0;
        if (!relative(bytes, at + 30, at + 34, target) || target == crt.begin) continue;
        const Function* mainFn = functionAt(image, target);
        if (mainFn) {
            if (mainFn == &crt || !directUnwind(bytes, image, *mainFn)) continue;
        } else if (!owned(image, target, 28, true)) {
            continue;
        }
        if (foundMain && foundMain != target) return; // ambiguous
        foundMain = target;
    }
    if (!foundMain) return;
    candidate.mainRva = foundMain;

    // Optional Rust C-entry shim: `main` packages `fn() -> ()` (`rust_main`) and
    // calls `std::rt::lang_start_internal` (or `std::rt::lang_start`). LLVM/rustc
    // sometimes omits `main` from `.pdata` while keeping `rust_main` and `lang_start`.
    const Function* mainFn = functionAt(image, foundMain);
    uint32_t mBegin = foundMain;
    uint32_t mSpan = 64;
    if (mainFn) {
        mSpan = mainFn->end - mainFn->begin;
    } else {
        const auto nextIt = std::upper_bound(image.functions.begin(), image.functions.end(), foundMain,
            [](uint32_t addr, const Function& f) { return addr < f.begin; });
        if (nextIt != image.functions.end())
            mSpan = std::min<uint32_t>(mSpan, nextIt->begin - foundMain);
    }
    if (mSpan < 24 || mSpan > 96 || !owned(image, mBegin, mSpan, true)) return;

    const bool movR9Rdx =
        (bytes[mBegin + 4] == 0x4c && bytes[mBegin + 5] == 0x8b && bytes[mBegin + 6] == 0xca) ||
        (bytes[mBegin + 4] == 0x49 && bytes[mBegin + 5] == 0x89 && bytes[mBegin + 6] == 0xd1);
    const bool movR8Rdx =
        (bytes[mBegin + 4] == 0x4c && bytes[mBegin + 5] == 0x8b && bytes[mBegin + 6] == 0xc2) ||
        (bytes[mBegin + 4] == 0x49 && bytes[mBegin + 5] == 0x89 && bytes[mBegin + 6] == 0xd0);

    // Shape 1: sub rsp, imm8; mov r9, rdx; movsxd r8, ecx; lea rax, [rip+rust_main] ... call lang_start_internal
    if (bytes[mBegin] == 0x48 && bytes[mBegin + 1] == 0x83 && bytes[mBegin + 2] == 0xec &&
        movR9Rdx &&
        bytes[mBegin + 7] == 0x4c && bytes[mBegin + 8] == 0x63 && bytes[mBegin + 9] == 0xc1 &&
        bytes[mBegin + 10] == 0x48 && bytes[mBegin + 11] == 0x8d && bytes[mBegin + 12] == 0x05) {
        const uint8_t frameImm = bytes[mBegin + 3];
        uint32_t rustMain = 0;
        if (!relative(bytes, mBegin + 13, mBegin + 17, rustMain) || rustMain == foundMain) return;
        const Function* rustFn = functionAt(image, rustMain);
        if (!rustFn) return;
        uint32_t langStart = 0;
        for (uint32_t p = 17; p + 10 <= mSpan; ++p) {
            const uint32_t at = mBegin + p;
            if (bytes[at] == 0xe8 &&
                bytes[at + 5] == 0x48 && bytes[at + 6] == 0x83 && bytes[at + 7] == 0xc4 &&
                bytes[at + 8] == frameImm && bytes[at + 9] == 0xc3) {
                uint32_t callTarget = 0;
                if (relative(bytes, at + 1, at + 5, callTarget) && callTarget != foundMain) {
                    const Function* rtFn = functionAt(image, callTarget);
                    if (rtFn && rtFn != rustFn) langStart = callTarget;
                }
                break;
            }
        }
        if (langStart) {
            candidate.rustMainRva = rustMain;
            candidate.rustLangStartRva = langStart;
        }
        return;
    }

    // Shape 2: sub rsp, 0x28; mov r8, rdx; movsxd rdx, ecx; lea rcx, [rip+rust_main]; call lang_start
    if (mSpan >= 28 &&
        bytes[mBegin] == 0x48 && bytes[mBegin + 1] == 0x83 && bytes[mBegin + 2] == 0xec &&
        movR8Rdx &&
        bytes[mBegin + 7] == 0x48 && bytes[mBegin + 8] == 0x63 && bytes[mBegin + 9] == 0xd1 &&
        bytes[mBegin + 10] == 0x48 && bytes[mBegin + 11] == 0x8d && bytes[mBegin + 12] == 0x0d &&
        bytes[mBegin + 17] == 0xe8 &&
        bytes[mBegin + 22] == 0x48 && bytes[mBegin + 23] == 0x83 && bytes[mBegin + 24] == 0xc4 &&
        bytes[mBegin + 25] == bytes[mBegin + 3] && bytes[mBegin + 26] == 0xc3) {
        uint32_t rustMain = 0, langStart = 0;
        if (relative(bytes, mBegin + 13, mBegin + 17, rustMain) &&
            relative(bytes, mBegin + 18, mBegin + 22, langStart) &&
            rustMain != foundMain && langStart != foundMain) {
            const Function* rustFn = functionAt(image, rustMain);
            const Function* rtFn = functionAt(image, langStart);
            if (rustFn && rtFn && rustFn != rtFn) {
                candidate.rustMainRva = rustMain;
                candidate.rustLangStartRva = langStart;
            }
        }
    }
}

bool recognize(const std::vector<uint8_t>& bytes, const Image& image,
               const Function& entry, PeEntryCandidate& candidate) {
    constexpr uint8_t wrapper[] = { 0x48, 0x83, 0xec, 0x28, 0xe8 };
    constexpr uint8_t wrapperTail[] = { 0x48, 0x83, 0xc4, 0x28, 0xe9 };
    if (entry.end - entry.begin != 18 || !directUnwind(bytes, image, entry) ||
        !matches(bytes, entry.begin, wrapper) || !matches(bytes, entry.begin + 9, wrapperTail)) return false;
    uint32_t cookieInit = 0, crtMain = 0;
    if (!relative(bytes, entry.begin + 5, entry.begin + 9, cookieInit) ||
        !relative(bytes, entry.begin + 14, entry.begin + 18, crtMain)) return false;
    const Function* cookie = functionAt(image, cookieInit);
    const Function* crt = functionAt(image, crtMain);
    if (!cookie || !crt || cookie == crt || cookie == &entry || crt == &entry ||
        !directUnwind(bytes, image, *cookie) || !directUnwind(bytes, image, *crt) ||
        cookie->end - cookie->begin < 35 || crt->end - crt->begin < 33) return false;

    // One recognized instruction-aligned MSVC x64 __security_init_cookie
    // prefix. No raw search inside a function can manufacture these semantics.
    constexpr uint8_t cookiePrefix[] = {
        0x48,0x89,0x5c,0x24,0x18,0x55,0x48,0x8b,0xec,0x48,0x83,0xec,0x30,0x48,0x8b,0x05
    };
    constexpr uint8_t constantLoad[] = { 0x48,0xbb };
    constexpr uint8_t compare[] = { 0x48,0x3b,0xc3,0x75 };
    uint32_t cookieReference = 0;
    uint64_t constant = 0;
    if (!matches(bytes, cookieInit, cookiePrefix) ||
        !relative(bytes, cookieInit + 16, cookieInit + 20, cookieReference) || cookieReference != image.cookie ||
        !matches(bytes, cookieInit + 20, constantLoad) ||
        !read(bytes, uint64_t(cookieInit) + 22, constant) || constant != kDefaultCookie ||
        !matches(bytes, cookieInit + 30, compare)) return false;
    const int64_t branch = int64_t(cookieInit) + 35 + static_cast<int8_t>(bytes[cookieInit + 34]);
    if (branch < int64_t(cookieInit) + 35 || branch >= cookie->end) return false;

    // Corresponding __scrt_common_main_seh entry: preserved registers,
    // initialize_crt(1), test its boolean result and a forward failure edge.
    constexpr uint8_t crtPrefix[] = {
        0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48,0x83,0xec,0x30,
        0xb9,0x01,0x00,0x00,0x00,0xe8
    };
    constexpr uint8_t crtTest[] = { 0x84,0xc0,0x0f,0x84 };
    uint32_t initializeCrt = 0, failCrt = 0;
    if (!matches(bytes, crtMain, crtPrefix) || !matches(bytes, crtMain + 25, crtTest) ||
        !relative(bytes, crtMain + 21, crtMain + 25, initializeCrt) ||
        !owned(image, initializeCrt, 1, true) ||
        !relative(bytes, crtMain + 29, crtMain + 33, failCrt) ||
        failCrt < crtMain + 33 || failCrt >= crt->end) return false;

    candidate.entryRva = entry.begin;
    candidate.cookieInitRva = cookieInit;
    candidate.crtStartupRva = crtMain;
    candidate.securityCookieRva = image.cookie;
    candidate.loadConfigRva = image.loadConfig;
    candidate.runtimeFunctionRecordRva = entry.record;
    candidate.cookieRuntimeFunctionRecordRva = cookie->record;
    candidate.crtRuntimeFunctionRecordRva = crt->record;
    candidate.cookieLoadRva = cookieInit + 13;
    candidate.cookieCompareRva = cookieInit + 30;
    recognizeFollowOnMain(bytes, image, *crt, candidate);
    candidate.confidence = 0.90f +
        (candidate.mainRva != 0 ? 0.04f : 0.0f) +
        (candidate.rustMainRva != 0 ? 0.03f : 0.0f);
    candidate.evidence = "Static x64 CRT entry candidate at RVA " + hex(entry.begin) +
        "; exact 18-byte wrapper and active runtime-function record " + hex(entry.record) +
        "; cookie initialization " + hex(cookieInit) + " reads load-config cookie " + hex(image.cookie) +
        " and compares the MSVC initial cookie; tail branch reaches CRT initialization " + hex(crtMain);
    if (candidate.mainRva)
        candidate.evidence += "; UCRT invoke_main calls main at " + hex(candidate.mainRva);
    if (candidate.rustMainRva)
        candidate.evidence += " (Rust lang_start shim -> rust_main at " + hex(candidate.rustMainRva) + ")";
    candidate.evidence += ". Loader handoff, TLS/import readiness, and runnable output are not established.";
    return true;
}

} // namespace

PeEntryRecoveryResult RecoverPeEntryCandidates(const std::vector<uint8_t>& mappedImage,
    const PeEntryRecoveryOptions& options, const std::function<bool()>& cancelled) {
    PeEntryRecoveryResult result;
    if (!options.maxImageBytes || options.maxImageBytes > kMaxImageBytes ||
        !options.maxRuntimeFunctions || options.maxRuntimeFunctions > kMaxRuntimeFunctions ||
        mappedImage.empty() || mappedImage.size() > options.maxImageBytes) {
        result.diagnostics.push_back("Entry-candidate input or safety caps are invalid.");
        return result;
    }
    if (interrupted(cancelled, result)) return result;
    Image image;
    if (!parse(mappedImage, options, image, result, cancelled)) return result;
    for (const auto& function : image.functions) {
        if ((result.runtimeFunctionsInspected & 255u) == 0 && interrupted(cancelled, result)) return result;
        ++result.runtimeFunctionsInspected;
        PeEntryCandidate candidate;
        if (!recognize(mappedImage, image, function, candidate)) continue;
        if (!result.candidates.empty()) {
            result.candidates.clear();
            result.ambiguous = true;
            result.diagnostics.push_back("Multiple independently supported CRT wrappers make the entry candidate ambiguous.");
            return result;
        }
        result.candidates.push_back(std::move(candidate));
    }
    if (interrupted(cancelled, result)) return result;
    if (result.candidates.empty())
        result.diagnostics.push_back("No uniquely supported entry matched the bounded MSVC x64 CRT shape.");
    return result;
}

} // namespace ds

