#include "PackerDetect.h"
#include "BinaryFile.h"
#include "PeRepack.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <string_view>

namespace ds {
namespace {

constexpr uint32_t kScnCode = 0x00000020u;
constexpr uint32_t kScnExecute = 0x20000000u;
constexpr uint32_t kScnWrite = 0x80000000u;

std::string lowerAscii(std::string_view text) {
    std::string out(text);
    for (char& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return out;
}

std::string hex(uint64_t value) {
    char buffer[24];
    std::snprintf(buffer, sizeof(buffer), "0x%llx", static_cast<unsigned long long>(value));
    return buffer;
}

double entropyOf(const uint8_t* bytes, size_t size) {
    if (!bytes || !size) return 0.0;
    std::array<uint64_t, 256> counts{};
    for (size_t i = 0; i < size; ++i) ++counts[bytes[i]];
    double bits = 0.0;
    const double total = static_cast<double>(size);
    for (uint64_t count : counts) {
        if (!count) continue;
        const double p = static_cast<double>(count) / total;
        bits -= p * std::log2(p);
    }
    return bits;
}

bool executable(const Section& s) {
    return s.executable || (s.characteristics & (kScnExecute | kScnCode)) != 0;
}
bool writable(const Section& s) { return (s.characteristics & kScnWrite) != 0; }

uint64_t sectionSpan(const Section& s) { return std::max(s.virtualSize, s.rawSize); }

bool sectionContains(const Section& s, uint64_t rva) {
    const uint64_t span = sectionSpan(s);
    return span && rva >= s.virtualAddress && rva - s.virtualAddress < span;
}

bool blankName(const std::string& name) {
    return std::all_of(name.begin(), name.end(), [](char c) { return c == ' ' || c == '\0'; });
}

bool standardSectionName(const std::string& name) {
    static const char* const kStandard[] = {
        ".text", ".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata",
        ".tls", ".bss", ".crt", ".gfids", ".00cfg", ".didat", "_rdata", ".xdata",
        ".sxdata", "code", "data", "bss", ".textbss", ".msvcjmc", ".voltbl", ".retplne",
        ".giats", ".gehcont", ".fptable", ".orpc", "init", "page", ".detourc", ".detourd",
        ".ndata", ".itext", ".didata", ".cormeta", ".sdata", ".srdata", ".wixburn",
        ".debug", ".buildid", ".eh_fram", ".ctors", ".dtors", ".symtab", ".rodata",
        ".text$mn", ".rodata1", ".tlsdata", ".imrsiv", ".mrdata", "fothk", ".a64xrm",
    };
    const std::string lowered = lowerAscii(name);
    for (const char* candidate : kStandard) if (lowered == candidate) return true;
    // MinGW/GCC split debug sections are /4, /19, ...
    return !lowered.empty() && lowered[0] == '/';
}

// Masked byte pattern parsed from "60 BE ?? ?? 8D".
struct Pattern {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask;
};

Pattern parsePattern(std::string_view text) {
    Pattern out;
    size_t at = 0;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    while (at < text.size()) {
        while (at < text.size() && text[at] == ' ') ++at;
        if (at + 1 >= text.size()) break;
        if (text[at] == '?') {
            out.bytes.push_back(0);
            out.mask.push_back(0);
        } else {
            const int hi = nibble(text[at]), lo = nibble(text[at + 1]);
            if (hi < 0 || lo < 0) return {};
            out.bytes.push_back(static_cast<uint8_t>(hi * 16 + lo));
            out.mask.push_back(1);
        }
        at += 2;
    }
    return out;
}

bool matchAt(const uint8_t* bytes, size_t available, size_t offset, const Pattern& pattern) {
    if (pattern.bytes.empty() || offset > available || pattern.bytes.size() > available - offset) return false;
    for (size_t i = 0; i < pattern.bytes.size(); ++i)
        if (pattern.mask[i] && bytes[offset + i] != pattern.bytes[i]) return false;
    return true;
}

enum ArchMask : uint8_t { kX86 = 1, kX64 = 2 };

struct EpSignature {
    const char* family;
    const char* variant;
    PackerClass cls;
    uint8_t arch;
    const char* pattern;
    float confidence;
};

// Entry-anchored stub prologues. Only shapes with a distinctive multi-instruction
// sequence are listed; a miss leaves the family unknown rather than guessed.
const EpSignature kEpSignatures[] = {
    { "UPX", "UPX x86 (pushad; mov esi; lea edi)", PackerClass::Compressor, kX86,
      "60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ??", 0.85f },
    { "UPX", "UPX x86 DLL (reason check; pushad; mov esi)", PackerClass::Compressor, kX86,
      "80 7C 24 08 01 0F 85 ?? ?? ?? ?? 60 BE ?? ?? ?? ?? 8D BE", 0.88f },
    { "UPX", "UPX x64 (push rbx/rsi/rdi/rbp; lea rsi,[rip]; lea rdi,[rsi])", PackerClass::Compressor, kX64,
      "53 56 57 55 48 8D 35 ?? ?? ?? ?? 48 8D BE ?? ?? ?? ??", 0.85f },
    { "ASPack", "ASPack 2.1x (pushad; call +3; jmp)", PackerClass::Compressor, kX86,
      "60 E8 03 00 00 00 E9 EB 04 5D 45 55 C3 E8 01", 0.88f },
    { "MPRESS", "MPRESS x86 (pushad; GetPC; add eax; mov esi,[eax])", PackerClass::Compressor, kX86,
      "60 E8 00 00 00 00 58 05 ?? ?? ?? ?? 8B 30 03 F0", 0.82f },
    { "PECompact", "PECompact 2.x (SEH-trigger prologue)", PackerClass::Compressor, kX86,
      "B8 ?? ?? ?? ?? 50 64 FF 35 00 00 00 00 64 89 25 00 00 00 00 33 C0 89 08", 0.85f },
    { "FSG", "FSG 2.0 (xchg esp; popad; xchg esp,eax)", PackerClass::Compressor, kX86,
      "87 25 ?? ?? ?? ?? 61 94 55 A4 B6 80 FF 13", 0.88f },
    { "FSG", "FSG 1.3x (aPLib-style loop)", PackerClass::Compressor, kX86,
      "BE ?? ?? ?? ?? AD 93 AD 97 AD 56 96 B2 80 A4 B6 80 FF 13", 0.85f },
    { "Themida/WinLicense", "Themida 2.x loader (mov eax; pushad; or eax,eax; GetPC)", PackerClass::Protector, kX86,
      "B8 ?? ?? ?? ?? 60 0B C0 74 ?? E8 00 00 00 00 58 05", 0.8f },
};

struct SectionFamily { const char* name; const char* family; PackerClass cls; float confidence; };

const SectionFamily kSectionFamilies[] = {
    { "upx0", "UPX", PackerClass::Compressor, 0.6f },
    { "upx1", "UPX", PackerClass::Compressor, 0.6f },
    { "upx2", "UPX", PackerClass::Compressor, 0.6f },
    { "upx3", "UPX", PackerClass::Compressor, 0.6f },
    { ".vmp0", "VMProtect", PackerClass::Virtualizer, 0.65f },
    { ".vmp1", "VMProtect", PackerClass::Virtualizer, 0.65f },
    { ".vmp2", "VMProtect", PackerClass::Virtualizer, 0.65f },
    { ".themida", "Themida/WinLicense", PackerClass::Protector, 0.7f },
    { ".winlice", "Themida/WinLicense", PackerClass::Protector, 0.7f },
    { ".aspack", "ASPack", PackerClass::Compressor, 0.65f },
    { ".adata", "ASPack", PackerClass::Compressor, 0.35f },
    { ".petite", "Petite", PackerClass::Compressor, 0.65f },
    { ".nsp0", "NsPack", PackerClass::Compressor, 0.65f },
    { ".nsp1", "NsPack", PackerClass::Compressor, 0.65f },
    { ".nsp2", "NsPack", PackerClass::Compressor, 0.65f },
    { ".enigma1", "Enigma Protector", PackerClass::Protector, 0.7f },
    { ".enigma2", "Enigma Protector", PackerClass::Protector, 0.7f },
    { ".mpress1", "MPRESS", PackerClass::Compressor, 0.65f },
    { ".mpress2", "MPRESS", PackerClass::Compressor, 0.65f },
    { ".boom", "BoxedApp", PackerClass::Protector, 0.6f },
    { ".perplex", "Perplex", PackerClass::Protector, 0.6f },
    { ".vlizer", "Code Virtualizer (Oreans)", PackerClass::Virtualizer, 0.7f },
    { ".ndata", "NSIS installer", PackerClass::Installer, 0.55f },
    { ".wixburn", "WiX Burn bundle", PackerClass::Installer, 0.7f },
};

enum class MarkerScope : uint8_t { ManagedIdentifier, Overlay };
struct TextMarker { std::string_view text; const char* family; PackerClass cls; float confidence; MarkerScope scope; };

// Managed markers must be exact NUL-delimited identifiers (the #Strings heap
// spelling), so a tool that merely mentions the name is not matched.
// Installer markers are searched only in the overlay, where the setup data
// actually lives; strings elsewhere (for example Windows' own installer
// heuristics in KERNEL32) are not evidence of a container.
const TextMarker kTextMarkers[] = {
    { "ConfusedByAttribute", "ConfuserEx", PackerClass::ManagedObfuscator, 0.85f, MarkerScope::ManagedIdentifier },
    { "SmartAssembly.Attributes", "SmartAssembly", PackerClass::ManagedObfuscator, 0.85f, MarkerScope::ManagedIdentifier },
    { "DotfuscatorAttribute", "Dotfuscator", PackerClass::ManagedObfuscator, 0.85f, MarkerScope::ManagedIdentifier },
    { "BabelObfuscatorAttribute", "Babel Obfuscator", PackerClass::ManagedObfuscator, 0.85f, MarkerScope::ManagedIdentifier },
    { "ObfuscatedByGoliath", "Goliath .NET Obfuscator", PackerClass::ManagedObfuscator, 0.85f, MarkerScope::ManagedIdentifier },
    { "CryptoObfuscator", "Crypto Obfuscator", PackerClass::ManagedObfuscator, 0.75f, MarkerScope::ManagedIdentifier },
    { std::string_view("\xEF\xBE\xAD\xDENullsoftInst", 16), "NSIS installer", PackerClass::Installer, 0.9f, MarkerScope::Overlay },
    { "Inno Setup Setup Data", "Inno Setup installer", PackerClass::Installer, 0.9f, MarkerScope::Overlay },
    { std::string_view("7z\xBC\xAF\x27\x1C", 6), "7-Zip SFX archive", PackerClass::Installer, 0.75f, MarkerScope::Overlay },
    { std::string_view("Rar!\x1A\x07", 6), "RAR SFX archive", PackerClass::Installer, 0.75f, MarkerScope::Overlay },
};

struct FamilyAccumulator {
    PackerIdentification id;
    float miss = 1.0f; // noisy-or complement
};

class Detector {
public:
    Detector(const BinaryFile& binary, const PackerDetectOptions& options,
             const std::function<bool()>& cancelled)
        : bin_(binary), options_(options), cancelled_(cancelled) {}

    PackerReport run();

private:
    bool stop() {
        if (report_.cancelled) return true;
        if (cancelled_ && cancelled_()) report_.cancelled = true;
        return report_.cancelled;
    }
    void generic(std::string code, std::string detail, float weight,
                 bool vaValid = false, uint64_t va = 0) {
        PackerEvidence e;
        e.code = std::move(code); e.detail = std::move(detail); e.weight = weight;
        e.va = va; e.vaValid = vaValid;
        report_.evidence.push_back(std::move(e));
    }
    void family(const char* name, PackerClass cls, float confidence, PackerEvidence evidence,
                std::string version = {}) {
        auto& acc = families_[name];
        if (acc.id.family.empty()) { acc.id.family = name; acc.id.cls = cls; }
        if (acc.id.version.empty() && !version.empty()) acc.id.version = std::move(version);
        // One section family can list several names (UPX0/UPX1); additional
        // names of the same kind corroborate weakly rather than multiplying.
        bool duplicateKind = false;
        for (const auto& old : acc.id.evidence) duplicateKind |= old.code == evidence.code;
        const float effective = duplicateKind ? confidence * 0.25f : confidence;
        acc.miss *= 1.0f - std::clamp(effective, 0.0f, 0.99f);
        acc.id.evidence.push_back(std::move(evidence));
    }
    bool sectionBytes(const Section& s, const uint8_t*& bytes, size_t& size) const;
    bool vaInfo(uint64_t va, const Section*& owner) const;

    void analyzeSections();
    void analyzePackedLayout();
    void analyzeResidualProtector();
    void analyzeEntry();
    void analyzeImports();
    void analyzeMarkers();
    void analyzeTailJumps();
    void finish();

    const BinaryFile& bin_;
    const PackerDetectOptions& options_;
    const std::function<bool()>& cancelled_;
    PackerReport report_;
    std::map<std::string, FamilyAccumulator> families_;
    const Section* entrySection_ = nullptr;
    size_t entryIndex_ = SIZE_MAX;
    uint64_t entryRva_ = 0;
    bool is64_ = false;
    bool managed_ = false;
    bool pushadEntry_ = false;
    bool upxHeaderSeen_ = false, upxHeaderValid_ = false;
    bool packedOutputLayout_ = false;
    bool residualProtectorLayout_ = false;
};

bool Detector::sectionBytes(const Section& s, const uint8_t*& bytes, size_t& size) const {
    bytes = nullptr; size = 0;
    if (bin_.isMappedImage()) {
        size_t available = 0;
        const uint8_t* p = bin_.ptrFromRVA(s.virtualAddress, available);
        if (!p) return false;
        const uint64_t span = sectionSpan(s);
        bytes = p;
        size = static_cast<size_t>(std::min<uint64_t>(available, span));
        return size != 0;
    }
    const auto& data = bin_.bytes();
    if (!s.rawSize || s.rawOffset >= data.size()) return false;
    bytes = data.data() + s.rawOffset;
    size = static_cast<size_t>(std::min<uint64_t>(s.rawSize, data.size() - s.rawOffset));
    return size != 0;
}

bool Detector::vaInfo(uint64_t va, const Section*& owner) const {
    owner = nullptr;
    const uint64_t base = bin_.imageBase();
    if (va < base) return false;
    const uint64_t rva = va - base;
    for (const auto& s : bin_.sections())
        if (sectionContains(s, rva)) { owner = &s; return true; }
    return false;
}

void Detector::analyzeSections() {
    const auto& sections = bin_.sections();
    size_t firstExec = SIZE_MAX;
    size_t nonstandard = 0, blank = 0;
    float bestCodeEntropyWeight = 0.0f;
    for (size_t i = 0; i < sections.size(); ++i) {
        if (stop()) return;
        const Section& s = sections[i];
        PackerSectionStat stat;
        stat.name = s.name; stat.rva = s.virtualAddress; stat.virtualSize = s.virtualSize;
        stat.rawSize = s.rawSize; stat.characteristics = s.characteristics;
        stat.executable = executable(s); stat.writable = writable(s);
        stat.containsEntry = i == entryIndex_;
        if (stat.executable && firstExec == SIZE_MAX) firstExec = i;
        const uint8_t* bytes = nullptr; size_t size = 0;
        if (sectionBytes(s, bytes, size)) {
            if (size > options_.maxEntropyBytesPerSection) {
                size = options_.maxEntropyBytesPerSection;
                report_.partial = true;
            }
            stat.entropy = entropyOf(bytes, size);
            stat.entropyKnown = true;
        }
        // Section-name families (case-insensitive exact match).
        const std::string lowered = lowerAscii(s.name);
        for (const auto& known : kSectionFamilies) {
            if (lowered != known.name) continue;
            PackerEvidence e;
            e.code = "section-name";
            e.detail = "section " + s.name + " matches the " + known.family + " naming convention";
            e.va = bin_.imageBase() + s.virtualAddress;
            e.vaValid = e.va >= bin_.imageBase();
            family(known.family, known.cls, known.confidence, std::move(e));
        }
        if (blankName(s.name)) ++blank;
        else if (!standardSectionName(s.name)) ++nonstandard;

        const uint64_t va = bin_.imageBase() + s.virtualAddress;
        const bool vaValid = va >= bin_.imageBase();
        if (stat.executable && !s.rawSize && s.virtualSize >= 0x1000) {
            generic("virtual-only-code",
                    "executable section " + s.name + " has no file bytes but " + hex(s.virtualSize) +
                    " bytes of virtual size; its code must be written at runtime",
                    0.35f, vaValid, va);
        }
        if (stat.executable && stat.writable && i != entryIndex_) {
            generic("writable-code", "section " + s.name + " is both writable and executable", 0.08f, vaValid, va);
        }
        if (stat.entropyKnown && size >= 4096) {
            char text[160];
            if (stat.executable && stat.entropy >= 7.2) {
                std::snprintf(text, sizeof(text), "executable section %s has entropy %.2f bits/byte over %zu bytes (compressed or encrypted code)",
                              s.name.c_str(), stat.entropy, size);
                // Managed resources (images, compressed blobs) live inside .text,
                // so the same entropy is much weaker evidence for a CLR image.
                const float weight = managed_ ? 0.1f : (stat.entropy >= 7.6 ? 0.4f : 0.3f);
                if (weight > bestCodeEntropyWeight) bestCodeEntropyWeight = weight;
                generic("high-entropy-code", text, 0.0f, vaValid, va); // weight applied once below
            } else if (!stat.executable && stat.entropy >= 7.6 && lowered != ".rsrc") {
                std::snprintf(text, sizeof(text), "data section %s has entropy %.2f bits/byte over %zu bytes (compressed or encrypted data)",
                              s.name.c_str(), stat.entropy, size);
                generic("high-entropy-data", text, 0.12f, vaValid, va);
            }
        }
        report_.sections.push_back(std::move(stat));
    }
    if (bestCodeEntropyWeight > 0.0f) {
        for (auto& e : report_.evidence)
            if (e.code == "high-entropy-code") { e.weight = bestCodeEntropyWeight; break; }
    }
    if (blank) generic("blank-section-names", std::to_string(blank) + " section(s) have blank names", 0.15f);
    if (nonstandard >= 2)
        generic("nonstandard-section-names", std::to_string(nonstandard) +
                " sections use names outside common compiler/linker conventions", 0.1f);

    if (entryIndex_ != SIZE_MAX && entrySection_) {
        const Section& s = *entrySection_;
        const uint64_t va = bin_.imageBase() + s.virtualAddress;
        if (sections.size() > 1 && entryIndex_ == sections.size() - 1 && entryIndex_ != firstExec)
            generic("entry-last-section", "entry point is in the last section (" + s.name + ")", 0.15f, true, va);
        else if (firstExec != SIZE_MAX && entryIndex_ != firstExec)
            generic("entry-not-first-code", "entry point is in " + s.name +
                    ", not the first executable section (" + sections[firstExec].name + ")", 0.1f, true, va);
        if (executable(s) && writable(s))
            generic("entry-writable-code", "entry section " + s.name + " is writable and executable", 0.2f, true, va);
        if (!executable(s))
            generic("entry-not-executable", "entry section " + s.name + " is not marked executable", 0.2f, true, va);
        if (!s.rawSize && !bin_.isMappedImage())
            generic("entry-virtual-only", "entry section " + s.name +
                    " has no file bytes; code must be produced before the entry runs (for example by a TLS callback)", 0.3f, true, va);
        else if (s.rawSize && s.virtualSize >= s.rawSize * 4 && s.virtualSize - s.rawSize >= 0x10000)
            generic("entry-expands", "entry section " + s.name + " grows from " + hex(s.rawSize) +
                    " file bytes to " + hex(s.virtualSize) + " virtual bytes", 0.15f, true, va);
    }
}

// VMProtect / Themida / Enigma / Code Virtualizer, when their "pack the output"
// option is on, keep the original PE section names (.text/.rdata/.data/.pdata)
// but strip them to virtual-only (no file bytes) and add their own named
// section carrying the compressed image. The loader decompresses those bytes
// into the stripped sections at runtime. This shape is distinct from UPX, which
// renames every section (UPX0/UPX1). Static Packed-PE Recovery can strip this
// outer compression layer from the file; any virtualized code inside remains.
void Detector::analyzePackedLayout() {
    if (upxHeaderSeen_ || managed_) return;
    const auto& sections = bin_.sections();
    if (sections.size() < 3) return;
    size_t strippedStandard = 0, rawPayload = 0;
    std::string firstPayload;
    uint64_t payloadRaw = 0;
    bool firstIsStripped = false;
    for (size_t i = 0; i < sections.size(); ++i) {
        const Section& s = sections[i];
        const std::string lowered = lowerAscii(s.name);
        const bool standard = standardSectionName(s.name);
        if (standard && s.rawSize == 0 && s.virtualSize >= 0x200) {
            ++strippedStandard;
            if (i == 0) firstIsStripped = true;
        } else if (!standard && !blankName(s.name) && lowered != ".rsrc" && lowered != ".reloc" &&
                   s.rawSize >= 0x1000) {
            ++rawPayload;
            payloadRaw += s.rawSize;
            if (firstPayload.empty()) firstPayload = s.name;
        }
    }
    // Require the first section (normally .text) to be stripped, so an ordinary
    // image with a stray virtual-only section plus a data blob does not match.
    if (strippedStandard < 2 || rawPayload < 1 || !firstIsStripped) return;
    // The entry point must execute from a raw-backed (non-stripped) section.
    if (entrySection_ && entrySection_->rawSize == 0) { /* entry itself is produced at runtime: still packed */ }
    packedOutputLayout_ = true;
    char detail[224];
    std::snprintf(detail, sizeof(detail),
        "%zu original PE section(s) are present but stripped to virtual-only, and %zu renamed section(s) (e.g. %s, %s total file bytes) carry the compressed image produced at runtime",
        strippedStandard, rawPayload, firstPayload.c_str(), hex(payloadRaw).c_str());
    generic("packed-output-layout", detail, 0.45f,
            entrySection_ != nullptr, entrySection_ ? bin_.entryPointVA() : 0);
    // Only name a family structurally when a specific one was not already named
    // by section name or marker; otherwise let that stronger identity lead.
    bool haveNativeFamily = false;
    for (const auto& [name, acc] : families_)
        haveNativeFamily = haveNativeFamily || acc.id.cls != PackerClass::Installer;
    if (!haveNativeFamily) {
        PackerEvidence e;
        e.code = "packed-output-layout";
        e.detail = detail;
        e.va = entrySection_ ? bin_.entryPointVA() : 0;
        e.vaValid = entrySection_ != nullptr;
        family("VMProtect-class packer", PackerClass::Virtualizer, 0.72f, std::move(e));
    }
}

void Detector::analyzeResidualProtector() {
    if (packedOutputLayout_ || upxHeaderSeen_ || managed_ || !entrySection_ || entryIndex_ == SIZE_MAX) return;
    if (!standardSectionName(entrySection_->name) || entrySection_->rawSize < 0x1000) return;
    if (entryIndex_ >= report_.sections.size()) return;
    const auto& entryStat = report_.sections[entryIndex_];
    if (!entryStat.executable || !entryStat.entropyKnown || entryStat.entropy >= 7.0) return;
    // Entry must lie in the first executable section, and no standard code
    // section may remain virtual-only.
    for (size_t i = 0; i < report_.sections.size(); ++i) {
        const auto& s = report_.sections[i];
        if (s.executable && i < entryIndex_) return;
        if (s.executable && standardSectionName(s.name) && s.rawSize == 0 && s.virtualSize >= 0x1000) return;
    }
    size_t residualExec = 0;
    std::string firstResidual;
    for (size_t i = 0; i < report_.sections.size(); ++i) {
        if (i == entryIndex_) continue;
        const auto& s = report_.sections[i];
        if (!s.executable || s.rawSize < 0x1000 || !s.entropyKnown || s.entropy < 7.2) continue;
        if (!standardSectionName(s.name) || lowerAscii(s.name).find("vmp") != std::string::npos) {
            ++residualExec;
            if (firstResidual.empty()) firstResidual = s.name;
        }
    }
    if (!residualExec) return;
    bool stubbedImportsOrTls = false;
    for (const auto& e : report_.evidence) {
        if (e.code == "one-import-per-dll" || e.code == "loader-only-imports" || e.code == "tls-callback") {
            stubbedImportsOrTls = true;
            break;
        }
    }
    if (!stubbedImportsOrTls) return;

    residualProtectorLayout_ = true;
    // Primary code (.text) and entry are unpacked on disk; soften the generic
    // high-entropy-code weight so auxiliary VM/container sections keep the
    // image "Possibly packed" rather than claiming the main image is still compressed.
    for (auto& e : report_.evidence)
        if (e.code == "high-entropy-code" && e.weight > 0.15f) e.weight = 0.15f;

    char detail[240];
    std::snprintf(detail, sizeof(detail),
        "primary code section %s and entry point are raw-backed with normal code entropy (%.2f bits/byte), while %zu high-entropy protector section(s) (e.g. %s) and stubbed imports/TLS callbacks remain",
        entrySection_->name.c_str(), entryStat.entropy, residualExec, firstResidual.c_str());
    generic("residual-protector-sections", detail, 0.0f, true, bin_.entryPointVA());
    bool haveNativeFamily = false;
    for (const auto& [name, acc] : families_)
        haveNativeFamily = haveNativeFamily || acc.id.cls != PackerClass::Installer;
    if (!haveNativeFamily) {
        PackerEvidence e;
        e.code = "residual-protector-sections";
        e.detail = detail;
        e.va = bin_.entryPointVA();
        e.vaValid = true;
        family("VMProtect-class protector", PackerClass::Virtualizer, 0.58f, std::move(e));
    }
}

void Detector::analyzeEntry() {
    size_t available = 0;
    const uint64_t epVA = bin_.entryPointVA();
    const uint8_t* ep = bin_.ptrFromVA(epVA, available);
    if (!ep || !available) return;
    const size_t n = std::min<size_t>(available, 96);
    const uint8_t arch = is64_ ? kX64 : kX86;
    for (const auto& sig : kEpSignatures) {
        if (!(sig.arch & arch)) continue;
        if (!matchAt(ep, n, 0, parsePattern(sig.pattern))) continue;
        PackerEvidence e;
        e.code = "ep-signature";
        e.detail = std::string("entry point matches ") + sig.variant;
        e.va = epVA; e.vaValid = true;
        family(sig.family, sig.cls, sig.confidence, std::move(e));
    }
    if (!is64_ && n >= 1 && (ep[0] == 0x60 || (n >= 2 && ep[0] == 0x9C && ep[1] == 0x60))) {
        pushadEntry_ = true;
        generic("entry-pushad", ep[0] == 0x60 ? "entry begins with PUSHAD (stub saves all registers before unpacking)"
                                               : "entry begins with PUSHFD; PUSHAD (stub saves all state before unpacking)",
                0.25f, true, epVA);
    }
    // GetPC: call $+5 followed by pop reg near the entry.
    for (size_t i = 0; i + 6 <= std::min<size_t>(n, 32); ++i) {
        if (ep[i] == 0xE8 && ep[i + 1] == 0 && ep[i + 2] == 0 && ep[i + 3] == 0 && ep[i + 4] == 0 &&
            ep[i + 5] >= 0x58 && ep[i + 5] <= 0x5F) {
            generic("entry-getpc", "entry stub computes its own address (CALL $+5; POP) at " + hex(epVA + i),
                    0.2f, true, epVA + i);
            break;
        }
    }
    // Immediate transfer to another section.
    uint64_t target = 0;
    bool transfer = false;
    if (n >= 5 && ep[0] == 0xE9) {
        int32_t rel = 0; std::memcpy(&rel, ep + 1, 4);
        target = epVA + 5 + static_cast<int64_t>(rel);
        if (!is64_) target &= 0xFFFFFFFFull;
        transfer = true;
    } else if (!is64_ && n >= 6 && ep[0] == 0x68 && ep[5] == 0xC3) {
        uint32_t imm = 0; std::memcpy(&imm, ep + 1, 4);
        target = imm;
        transfer = true;
    }
    if (transfer) {
        const Section* owner = nullptr;
        if (vaInfo(target, owner) && owner && owner != entrySection_)
            generic("entry-transfer", "entry immediately transfers to " + hex(target) + " in section " + owner->name,
                    0.15f, true, epVA);
    }
    // VMProtect-style VM entry: push imm32; call rel32 into another section.
    if (n >= 10 && ep[0] == 0x68 && ep[5] == 0xE8) {
        int32_t rel = 0; std::memcpy(&rel, ep + 6, 4);
        uint64_t callTarget = epVA + 10 + static_cast<int64_t>(rel);
        if (!is64_) callTarget &= 0xFFFFFFFFull;
        const Section* owner = nullptr;
        if (vaInfo(callTarget, owner) && owner && owner != entrySection_) {
            generic("entry-vm-dispatch", "entry pushes an immediate and calls into " + owner->name +
                    " (shape of a virtual-machine entry)", 0.15f, true, epVA);
        }
    }
}

void Detector::analyzeImports() {
    const auto& imports = bin_.imports();
    std::map<std::string, std::vector<std::string>> byDll;
    for (const auto& im : imports) {
        if (im.delayed) continue;
        byDll[lowerAscii(im.dll)].push_back(lowerAscii(im.name));
    }
    if (managed_) return; // mscoree!_CorExeMain is the normal managed import shape
    if (byDll.empty()) {
        if (!bin_.isDll() && bin_.hasEntryPoint())
            generic("no-imports", "the executable has no static imports; APIs must be resolved at runtime", 0.2f);
        return;
    }
    static const char* const kLoader[] = {
        "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "getprocaddress",
        "getmodulehandlea", "getmodulehandlew", "virtualalloc", "virtualprotect", "virtualfree",
        "exitprocess", "ldrloaddll", "ldrgetprocedureaddress", "getmodulehandleexa", "getmodulehandleexw",
    };
    auto loaderApi = [](const std::string& name) {
        for (const char* known : kLoader) if (name == known) return true;
        return false;
    };
    size_t total = 0, singles = 0, others = 0;
    bool resolver = false, loadLibrary = false, onlyLoader = true;
    for (const auto& [dll, names] : byDll) {
        total += names.size();
        const bool core = dll == "kernel32.dll" || dll == "ntdll.dll" || dll == "kernelbase.dll";
        if (!core) { ++others; if (names.size() == 1) ++singles; }
        for (const auto& name : names) {
            resolver |= name == "getprocaddress" || name == "ldrgetprocedureaddress";
            loadLibrary |= name.rfind("loadlibrary", 0) == 0 || name == "ldrloaddll";
            if (core && !loaderApi(name)) onlyLoader = false;
        }
    }
    if (others >= 2 && singles == others && total <= byDll.size() + 8) {
        generic("one-import-per-dll", "each of " + std::to_string(others) +
                " non-core DLLs contributes exactly one import (the real import table is likely rebuilt at runtime)", 0.3f);
    }
    if (resolver && loadLibrary && onlyLoader && byDll.count("kernel32.dll")) {
        generic("loader-only-imports", "core imports are limited to loader APIs (LoadLibrary/GetProcAddress/VirtualAlloc/VirtualProtect)", 0.25f);
    } else if (total <= 3 && resolver) {
        generic("minimal-imports", "only " + std::to_string(total) + " static import(s), including a runtime API resolver", 0.2f);
    }
}

// Same acceptance rule as Core/UpxUnpack's probe (PE format id and the
// pack-header checksum), kept here so triage does not link the decoders.
bool validUpxPackHeader(const std::vector<uint8_t>& data, size_t at) {
    if (at > data.size() || data.size() - at < 32 || std::memcmp(data.data() + at, "UPX!", 4) != 0) return false;
    const uint8_t* p = data.data() + at;
    if (p[5] != 9 && p[5] != 36) return false; // win32/pe i386, win64/pe amd64
    const size_t size = p[4] <= 3 ? 24 : p[4] <= 9 ? 28 : 32;
    unsigned sum = 0;
    for (size_t k = 4; k + 1 < size; ++k) sum += p[k];
    return p[size - 1] == sum % 251;
}

void Detector::analyzeMarkers() {
    const auto& data = bin_.bytes();
    if (!bin_.isMappedImage()) {
        const auto& sections = bin_.sections();
        auto scan = [&](uint64_t from) {
            for (uint64_t i = from; i < from + 1024 && i + 32 <= data.size(); ++i) {
                if (std::memcmp(data.data() + i, "UPX!", 4) != 0) continue;
                upxHeaderSeen_ = true;
                if (validUpxPackHeader(data, static_cast<size_t>(i))) { upxHeaderValid_ = true; return; }
            }
        };
        if (sections.size() > 1 && sections[1].rawOffset >= 64) scan(sections[1].rawOffset - 64);
        if (!upxHeaderValid_ && sections.size() > 2) scan(sections[2].rawOffset);
        if (!upxHeaderValid_) {
            uint32_t streamLen = 0, streamAdler = 0;
            size_t streamOff = 0;
            if (ProbeDsUpx1Stream(data, streamLen, streamAdler, streamOff)) {
                upxHeaderSeen_ = true;
                upxHeaderValid_ = true;
                PackerEvidence e;
                e.code = "upx1-stream-header";
                e.detail = "Verified UPX1 (0x55505831) stream container (" + std::to_string(streamLen) +
                           " bytes) at file offset " + hex(streamOff);
                e.fileOffset = streamOff;
                e.fileOffsetValid = true;
                family("UPX", PackerClass::Compressor, 0.90f, std::move(e), "UPX1");
            }
        }
    }
    // UPX writes "<version>\0UPX!" into the header slack of packed PE images.
    const size_t headerEnd = std::min<size_t>(data.size(), std::max<size_t>(bin_.mappedHeaderBytes(), 0x400));
    for (size_t i = 0; i + 4 <= std::min<size_t>(headerEnd, 0x1000); ++i) {
        if (std::memcmp(data.data() + i, "UPX!", 4) != 0) continue;
        std::string version;
        if (i >= 2 && data[i - 1] == 0) {
            size_t start = i - 1;
            while (start > 0 && i - start < 10 &&
                   ((data[start - 1] >= '0' && data[start - 1] <= '9') || data[start - 1] == '.')) --start;
            version.assign(reinterpret_cast<const char*>(data.data() + start), i - 1 - start);
            if (version.size() < 3 || version.find('.') == std::string::npos) version.clear();
        }
        PackerEvidence e;
        e.code = "header-marker";
        e.detail = "UPX pack header marker \"UPX!\" in the PE header region at file offset " + hex(i) +
                   (version.empty() ? std::string() : " (version string " + version + ")");
        e.fileOffset = i; e.fileOffsetValid = true;
        family("UPX", PackerClass::Compressor, 0.7f, std::move(e), version);
        break;
    }
    const std::string_view whole(reinterpret_cast<const char*>(data.data()), data.size());
    std::string_view managedText, overlayText;
    size_t overlayBase = 0;
    if (managed_) {
        managedText = whole.substr(0, std::min(data.size(), options_.maxManagedMarkerScanBytes));
        if (managedText.size() < data.size()) report_.partial = true;
    }
    if (bin_.hasOverlay() && !bin_.isMappedImage() && bin_.overlayOffset() < data.size()) {
        overlayBase = static_cast<size_t>(bin_.overlayOffset());
        overlayText = whole.substr(overlayBase, std::min(data.size() - overlayBase, options_.maxManagedMarkerScanBytes));
    }
    for (const auto& marker : kTextMarkers) {
        if (stop()) return;
        const bool managedScope = marker.scope == MarkerScope::ManagedIdentifier;
        const std::string_view haystack = managedScope ? managedText : overlayText;
        if (haystack.empty()) continue;
        size_t at = haystack.find(marker.text);
        for (int attempts = 0; managedScope && at != std::string_view::npos && attempts < 64; ++attempts) {
            const size_t end = at + marker.text.size();
            if (at > 0 && haystack[at - 1] == '\0' && end < haystack.size() && haystack[end] == '\0') break;
            at = haystack.find(marker.text, at + 1);
        }
        if (managedScope && at != std::string_view::npos) {
            const size_t end = at + marker.text.size();
            if (!(at > 0 && haystack[at - 1] == '\0' && end < haystack.size() && haystack[end] == '\0'))
                at = std::string_view::npos;
        }
        if (at == std::string_view::npos) continue;
        const size_t fileOffset = managedScope ? at : overlayBase + at;
        PackerEvidence e;
        e.code = managedScope ? "managed-marker" : "installer-marker";
        std::string printable;
        for (char c : marker.text) if (c >= 0x20 && c < 0x7F) printable.push_back(c);
        e.detail = std::string(managedScope ? "managed identifier \"" : "overlay container signature \"") + printable +
                   "\" at file offset " + hex(fileOffset);
        e.fileOffset = fileOffset; e.fileOffsetValid = true;
        family(marker.family, marker.cls, marker.confidence, std::move(e));
    }
    if (bin_.hasOverlay() && !bin_.isMappedImage()) {
        const uint64_t off = bin_.overlayOffset();
        uint64_t end = data.size();
        const uint64_t so = bin_.securityDirOffset(), ss = bin_.securityDirSize();
        if (so && so < end && ss && so + ss >= end) end = so;
        if (off < end && end - off >= 4096) {
            const size_t size = static_cast<size_t>(std::min<uint64_t>(end - off, options_.maxEntropyBytesPerSection));
            const double bits = entropyOf(data.data() + off, size);
            if (bits >= 7.5) {
                char text[160];
                std::snprintf(text, sizeof(text), "overlay at file offset 0x%llx (%llu bytes) has entropy %.2f bits/byte",
                              static_cast<unsigned long long>(off), static_cast<unsigned long long>(end - off), bits);
                PackerEvidence e;
                e.code = "high-entropy-overlay"; e.detail = text; e.weight = 0.1f;
                e.fileOffset = off; e.fileOffsetValid = true;
                report_.evidence.push_back(std::move(e));
            }
        }
    }
}

// A transfer from the stub into a section that the file image leaves empty is
// the classic compressor hand-off. Only recognized stack-restore shapes or a
// transfer at the entry itself publish a hint; random E9 bytes inside
// compressed data would otherwise land in a large virtual section by chance.
void Detector::analyzeTailJumps() {
    if (!entrySection_) return;
    const uint8_t* bytes = nullptr; size_t size = 0;
    if (!sectionBytes(*entrySection_, bytes, size)) return;
    // Stubs keep their tail near the entry: search a bounded window that
    // starts shortly before it, rather than every byte of a large code section.
    uint64_t sectionVA = bin_.imageBase() + entrySection_->virtualAddress;
    const uint64_t entryOffset = entryRva_ - entrySection_->virtualAddress;
    if (size > options_.maxTailScanBytes) {
        const uint64_t lead = std::min<uint64_t>(0x10000, options_.maxTailScanBytes / 4);
        const size_t start = static_cast<size_t>(std::min<uint64_t>(entryOffset > lead ? entryOffset - lead : 0, size));
        bytes += start; size -= start; sectionVA += start;
        size = std::min(size, options_.maxTailScanBytes);
    }
    const uint64_t epVA = bin_.entryPointVA();
    static const Pattern kUpx32Tail = parsePattern("61 8D 44 24 80 6A 00 39 C4 75 FA 83 EC 80");
    static const Pattern kUpx64Tail = parsePattern("48 8D 44 24 80 6A 00 48 39 C4 75 F9 48 83 EC 80");
    auto runtimeFilled = [&](const Section& target, uint64_t targetVA) {
        if (bin_.isMappedImage()) return true; // a dump already holds the written code
        if (!target.rawSize) return true;
        uint64_t off = 0;
        if (!bin_.vaToOffset(targetVA, off)) return true; // beyond raw data: zero-filled at load
        const auto& data = bin_.bytes();
        if (off >= data.size()) return true;
        const size_t probe = static_cast<size_t>(std::min<uint64_t>(32, data.size() - off));
        for (size_t i = 0; i < probe; ++i) if (data[static_cast<size_t>(off) + i]) return false;
        return true;
    };
    auto add = [&](uint64_t source, uint64_t target, const char* pattern, float confidence) {
        const Section* owner = nullptr;
        if (!vaInfo(target, owner) || !owner || owner == entrySection_) return;
        if (!executable(*owner) || !runtimeFilled(*owner, target)) return;
        for (auto& old : report_.oepHints) {
            if (old.targetVA != target) continue;
            if (confidence > old.confidence) { old.confidence = confidence; old.sourceVA = source; old.pattern = pattern; }
            return;
        }
        PackerOepHint hint;
        hint.targetVA = target; hint.sourceVA = source; hint.targetSection = owner->name;
        hint.pattern = pattern; hint.confidence = confidence;
        report_.oepHints.push_back(std::move(hint));
    };
    for (size_t i = 0; i + 5 <= size; ++i) {
        if ((i & 0xFFFFF) == 0 && stop()) return;
        const uint64_t at = sectionVA + i;
        if (bytes[i] == 0xE9) {
            int32_t rel = 0; std::memcpy(&rel, bytes + i + 1, 4);
            uint64_t target = at + 5 + static_cast<int64_t>(rel);
            if (!is64_) target &= 0xFFFFFFFFull;
            const char* pattern = nullptr; float confidence = 0.0f;
            if (!is64_ && i >= kUpx32Tail.bytes.size() && matchAt(bytes, size, i - kUpx32Tail.bytes.size(), kUpx32Tail)) {
                pattern = "POPAD; stack-scrub loop; JMP (UPX tail)"; confidence = 0.9f;
            } else if (is64_ && i >= kUpx64Tail.bytes.size() && matchAt(bytes, size, i - kUpx64Tail.bytes.size(), kUpx64Tail)) {
                pattern = "stack-scrub loop; SUB RSP,-80h; JMP (UPX x64 tail)"; confidence = 0.88f;
            } else if (!is64_ && i >= 1 && bytes[i - 1] == 0x61) {
                pattern = "POPAD; JMP"; confidence = 0.75f;
            } else if (is64_ && i >= 4 && bytes[i - 4] == 0x5D && bytes[i - 3] == 0x5F && bytes[i - 2] == 0x5E && bytes[i - 1] == 0x5B) {
                pattern = "POP RBP/RDI/RSI/RBX; JMP"; confidence = 0.7f;
            } else if (at == epVA) {
                pattern = "JMP at entry"; confidence = 0.5f;
            }
            if (pattern) add(at, target, pattern, confidence);
        } else if (!is64_ && bytes[i] == 0x68 && i + 6 <= size && bytes[i + 5] == 0xC3 && i >= 1 && bytes[i - 1] == 0x61) {
            uint32_t imm = 0; std::memcpy(&imm, bytes + i + 1, 4);
            add(at, imm, "POPAD; PUSH imm32; RET", 0.7f);
        }
    }
    std::sort(report_.oepHints.begin(), report_.oepHints.end(), [](const auto& a, const auto& b) {
        return a.confidence != b.confidence ? a.confidence > b.confidence : a.sourceVA < b.sourceVA;
    });
    if (report_.oepHints.size() > options_.maxOepHints) {
        report_.oepHints.resize(options_.maxOepHints);
        report_.partial = true;
    }
}

void Detector::finish() {
    float miss = 1.0f;
    for (const auto& e : report_.evidence) miss *= 1.0f - std::clamp(e.weight, 0.0f, 0.95f);
    report_.score = std::clamp(1.0f - miss, 0.0f, 1.0f);
    for (auto& [_, acc] : families_) {
        acc.id.confidence = std::clamp(1.0f - acc.miss, 0.0f, 0.98f);
        report_.families.push_back(std::move(acc.id));
    }
    std::sort(report_.families.begin(), report_.families.end(), [](const auto& a, const auto& b) {
        return a.confidence != b.confidence ? a.confidence > b.confidence : a.family < b.family;
    });
    const PackerIdentification* native = nullptr;
    const PackerIdentification* installer = nullptr;
    for (const auto& f : report_.families) {
        if (f.cls == PackerClass::Installer) { if (!installer) installer = &f; }
        else if (!native) native = &f;
    }
    if ((native && native->confidence >= 0.6f) || report_.score >= 0.6f)
        report_.verdict = PackerVerdict::Packed;
    else if (native || report_.score >= 0.3f)
        report_.verdict = PackerVerdict::Suspicious;

    const PackerIdentification* lead = native ? native : installer;
    std::string name = lead ? lead->family : std::string();
    if (lead && lead->cls == PackerClass::Installer && report_.verdict != PackerVerdict::Packed) {
        report_.route = PackerRoute::ExtractContainer;
        report_.routeAdvice = name + " container: extract the embedded payload (overlay/resources) instead of unpacking the setup stub.";
    } else if (lead && lead->cls == PackerClass::ManagedObfuscator) {
        report_.route = PackerRoute::ManagedDeobfuscation;
        report_.routeAdvice = name + " obfuscates managed metadata/IL; native unpacking does not apply. Use a .NET deobfuscator, then analyze the cleaned assembly.";
    } else if (lead && name == "VMProtect") {
        report_.route = PackerRoute::StaticPackedPeRecovery;
        report_.suggestedStrategy = UnpackStrategy::Hybrid;
        report_.routeAdvice = "VMProtect: try Static Packed-PE Recovery (PACKER_INFO/LZMA) first. If code remains packed, use Adaptive Unpack (Hybrid); a virtualized OEP can keep every candidate a hypothesis.";
    } else if (packedOutputLayout_ && lead &&
               (lead->cls == PackerClass::Virtualizer || lead->cls == PackerClass::Protector)) {
        // The "pack the output" compression layer is statically recoverable even
        // when the specific protector is not named; the VM/virtualized code is not.
        report_.route = PackerRoute::StaticPackedPeRecovery;
        report_.suggestedStrategy = UnpackStrategy::Hybrid;
        report_.routeAdvice = name + ": the original sections are present but stripped to virtual-only, with the "
            "compressed image in a renamed section (VMProtect/Themida/Enigma/Oreans \"pack the output\" shape). "
            "Static Packed-PE Recovery (PACKER_INFO/LZMA) can rebuild the disk image without executing it. Any "
            "virtualized functions stay virtualized, so treat the recovered entry as a hypothesis and use Adaptive "
            "Unpack (Hybrid) or Passive Process Dump for the remaining layer.";
    } else if (residualProtectorLayout_ && lead &&
               (lead->cls == PackerClass::Virtualizer || lead->cls == PackerClass::Protector)) {
        report_.route = PackerRoute::PassiveDump;
        report_.suggestedStrategy = UnpackStrategy::EntropySettle;
        report_.routeAdvice = name + " (outer compression layer unpacked): the primary code section (" +
            (entrySection_ ? entrySection_->name : std::string(".text")) +
            ") and entry point are mapped on disk, while retained protector sections and stubbed imports/TLS callbacks "
            "remain. Analyze the unpacked code statically, or use Passive Process Dump / Adaptive Unpack if live import "
            "or VM-stub state is needed.";
    } else if (lead && (lead->cls == PackerClass::Protector || lead->cls == PackerClass::Virtualizer)) {
        report_.route = PackerRoute::PassiveDump;
        report_.suggestedStrategy = UnpackStrategy::EntropySettle;
        report_.routeAdvice = name + " is an anti-debug protector: prefer Passive Process Dump (no debugger) after memory settles; expect redirected or virtualized imports that need manual review.";
    } else if (lead && name == "UPX" && upxHeaderValid_) {
        report_.route = PackerRoute::StaticPackedPeRecovery;
        report_.suggestedStrategy = UnpackStrategy::StackReturn;
        report_.routeAdvice = "UPX with an intact, checksummed pack header: Static Packed-PE Recovery restores the original PE "
                              "(header, imports, relocations, exports, resources) without executing it. Adaptive Unpack "
                              "(Stack return) remains the fallback.";
    } else if (lead && lead->cls == PackerClass::Compressor) {
        report_.route = PackerRoute::AdaptiveUnpack;
        report_.suggestedStrategy = (pushadEntry_ || name == "UPX") ? UnpackStrategy::StackReturn : UnpackStrategy::WriteExecute;
        report_.routeAdvice = name + " compressor: Adaptive Unpack with " +
            (report_.suggestedStrategy == UnpackStrategy::StackReturn ? std::string("Stack return (the stub restores saved registers before its tail jump)")
                                                                      : std::string("Write -> execute")) +
            (report_.oepHints.empty() ? std::string(".") : std::string("; a static tail-jump OEP hint is available."));
        if (name == "UPX") {
            // UPX identified from its stub or sections, but the metadata that
            // static restoration and `upx -d` need is missing or altered.
            report_.routeAdvice = std::string(upxHeaderSeen_ ? "UPX pack header fails its checksum or format check"
                                                             : "No UPX pack header was found") +
                " (scrambled or modified UPX), so static restoration is unavailable. " + report_.routeAdvice;
            PackerEvidence e;
            e.code = "upx-header-invalid";
            e.detail = upxHeaderSeen_ ? "UPX! marker present but its pack header is not a valid checksummed PE header"
                                      : "UPX stub/sections present without a UPX pack header";
            report_.evidence.push_back(std::move(e));
        }
    } else if (report_.verdict != PackerVerdict::NotIndicated) {
        report_.route = PackerRoute::AdaptiveUnpack;
        report_.suggestedStrategy = !report_.oepHints.empty() || pushadEntry_ ? UnpackStrategy::StackReturn : UnpackStrategy::Hybrid;
        report_.routeAdvice = "Unidentified packing indicators: Adaptive Unpack (" +
            std::string(report_.suggestedStrategy == UnpackStrategy::StackReturn ? "Stack return" : "Hybrid") +
            ") or Passive Process Dump; verify any OEP candidate before trusting the dump.";
    }

    char head[96];
    // Truncate so a sub-threshold score never prints as the threshold.
    std::snprintf(head, sizeof(head), "%s (score %.2f)", PackerVerdictName(report_.verdict),
                  std::floor(report_.score * 100.0f) / 100.0f);
    report_.summary = head;
    if (lead) {
        char conf[48];
        std::snprintf(conf, sizeof(conf), " %.0f%%", lead->confidence * 100.0f);
        report_.summary += "; " + lead->family + (lead->version.empty() ? std::string() : " " + lead->version) +
                           " [" + PackerClassName(lead->cls) + conf + "]";
    }
    if (!report_.oepHints.empty())
        report_.summary += "; tail-jump OEP hint " + hex(report_.oepHints.front().targetVA);
    if (report_.partial) report_.summary += "; bounded scan (partial)";
}

PackerReport Detector::run() {
    const BinFormat format = bin_.format();
    if (!bin_.loaded() || (format != BinFormat::PE32 && format != BinFormat::PE32Plus)) return report_;
    is64_ = format == BinFormat::PE32Plus;
    managed_ = bin_.clrDirRVA() != 0 && bin_.clrDirSize() != 0;
    if (bin_.hasEntryPoint()) {
        entryRva_ = bin_.entryPoint();
        const auto& sections = bin_.sections();
        for (size_t i = 0; i < sections.size(); ++i)
            if (sectionContains(sections[i], entryRva_)) { entrySection_ = &sections[i]; entryIndex_ = i; break; }
        if (!entrySection_ && entryRva_ < bin_.mappedHeaderBytes())
            generic("entry-in-header", "entry point " + hex(bin_.entryPointVA()) + " lies in the PE header region", 0.3f,
                    true, bin_.entryPointVA());
        else if (!entrySection_)
            generic("entry-outside-sections", "entry point " + hex(bin_.entryPointVA()) + " is outside every section", 0.3f,
                    true, bin_.entryPointVA());
    }
    report_.applicable = true;
    if (managed_) generic("managed-image", "CLR header present: native structural indicators are weaker for managed images", 0.0f);
    analyzeSections();
    if (stop()) return report_;
    analyzePackedLayout();
    if (bin_.hasEntryPoint()) analyzeEntry();
    analyzeImports();
    const auto& tls = bin_.peTls();
    if (!tls.callbacks.empty()) {
        const Section* first = nullptr;
        for (const auto& s : bin_.sections()) if (executable(s)) { first = &s; break; }
        for (uint64_t callback : tls.callbacks) {
            const Section* owner = nullptr;
            if (vaInfo(callback, owner) && owner && owner != first) {
                generic("tls-callback", "TLS callback " + hex(callback) + " runs before the entry point from section " + owner->name,
                        0.1f, true, callback);
                break;
            }
        }
    }
    analyzeResidualProtector();
    analyzeMarkers();
    if (stop()) return report_;
    analyzeTailJumps();
    if (stop()) return report_;
    finish();
    return report_;
}

} // namespace

PackerReport DetectPacker(const BinaryFile& binary, const PackerDetectOptions& options,
                          const std::function<bool()>& cancelled) {
    Detector detector(binary, options, cancelled);
    PackerReport report = detector.run();
    if (report.cancelled) {
        PackerReport cancelledReport;
        cancelledReport.cancelled = true;
        return cancelledReport;
    }
    return report;
}

const char* PackerClassName(PackerClass cls) noexcept {
    switch (cls) {
    case PackerClass::Compressor: return "compressor";
    case PackerClass::Protector: return "protector";
    case PackerClass::Virtualizer: return "virtualizing protector";
    case PackerClass::Installer: return "installer";
    case PackerClass::ManagedObfuscator: return "managed obfuscator";
    case PackerClass::Unknown: break;
    }
    return "unknown";
}

const char* PackerVerdictName(PackerVerdict verdict) noexcept {
    switch (verdict) {
    case PackerVerdict::Packed: return "Packed";
    case PackerVerdict::Suspicious: return "Possibly packed";
    case PackerVerdict::NotIndicated: break;
    }
    return "No packing indicators";
}

const char* PackerRouteName(PackerRoute route) noexcept {
    switch (route) {
    case PackerRoute::StaticPackedPeRecovery: return "Static Packed-PE Recovery";
    case PackerRoute::AdaptiveUnpack: return "Adaptive Unpack";
    case PackerRoute::PassiveDump: return "Passive Process Dump";
    case PackerRoute::ExtractContainer: return "Extract container payload";
    case PackerRoute::ManagedDeobfuscation: return ".NET deobfuscation";
    case PackerRoute::None: break;
    }
    return "None";
}

} // namespace ds
