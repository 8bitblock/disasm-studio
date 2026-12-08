// CodeExport.cpp -- see CodeExport.h.
#include "CodeExport.h"

#include "BinaryFile.h"
#include "ApiDatabase.h"
#include "Demangle.h"
#include "../Disasm/JvmDisassembler.h"
#include "../Disasm/GmlDisassembler.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace ds {
namespace {

namespace fs = std::filesystem;

NoreturnCallResolver ExportNoreturnResolver(const CodeExportRequest& req) {
    auto proven = std::make_shared<std::vector<uint64_t>>();
    auto forcedReturning = std::make_shared<std::vector<uint64_t>>();
    for (const CodeExportFunction& function : req.functions) {
        if (!function.noreturnValid) continue;
        (function.noreturn ? *proven : *forcedReturning).push_back(function.address);
    }
    if (req.binary) {
        for (const BinaryFile::Import& item : req.binary->imports())
            if (item.addressKnown && IsKnownNoreturnApi(item.name))
                proven->push_back(item.iatVA);
    }
    auto normalize = [](std::vector<uint64_t>& values) {
        std::sort(values.begin(), values.end());
        values.erase(std::unique(values.begin(), values.end()), values.end());
    };
    normalize(*proven);
    normalize(*forcedReturning);
    if (proven->empty()) return {};
    return [proven = std::move(proven), forcedReturning = std::move(forcedReturning)](
               uint64_t target) {
        return !std::binary_search(forcedReturning->begin(), forcedReturning->end(), target) &&
               std::binary_search(proven->begin(), proven->end(), target);
    };
}

fs::path PathFromUtf8(const std::string& path) {
    std::u8string u8(path.size(), u8'\0');
    if (!path.empty()) std::memcpy(u8.data(), path.data(), path.size());
    return fs::path(u8);
}

std::string Hex(uint64_t v, unsigned width = 0) {
    char b[40];
    if (width) std::snprintf(b, sizeof(b), "%0*llX", (int)width, (unsigned long long)v);
    else       std::snprintf(b, sizeof(b), "%llX", (unsigned long long)v);
    return b;
}

std::string Trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::string OneLine(std::string s) {
    for (char& c : s) if (c == '\r' || c == '\n') c = ' ';
    return s;
}

std::string BlockComment(std::string s) {
    s = OneLine(std::move(s));
    for (size_t p = s.find("*/"); p != std::string::npos; p = s.find("*/", p + 3))
        s.replace(p, 2, "* /");
    return s;
}

std::string EscapeCString(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\\': o += "\\\\"; break;
            case '"':  o += "\\\""; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c >= 0x20 && c < 0x7f) o += (char)c;
                else { char b[5]; std::snprintf(b, sizeof(b), "\\x%02X", c); o += b; }
                break;
        }
    }
    return o;
}

bool IsIdentStart(char c) {
    return std::isalpha((unsigned char)c) != 0 || c == '_';
}
bool IsIdentChar(char c) {
    return std::isalnum((unsigned char)c) != 0 || c == '_';
}

const std::unordered_set<std::string>& CKeywords() {
    static const std::unordered_set<std::string> k = {
        "auto","break","case","char","const","continue","default","do","double","else",
        "enum","extern","float","for","goto","if","inline","int","long","register",
        "restrict","return","short","signed","sizeof","static","struct","switch","typedef",
        "union","unsigned","void","volatile","while","_Alignas","_Alignof","_Atomic","_Bool",
        "_Complex","_Generic","_Imaginary","_Noreturn","_Static_assert","_Thread_local"
    };
    return k;
}

std::string SanitizeIdentifier(const std::string& original, uint64_t fallbackVA) {
    std::string s;
    s.reserve(original.size() + 8);
    for (unsigned char c : original) s += (std::isalnum(c) || c == '_') ? (char)c : '_';
    while (!s.empty() && s.back() == '_') s.pop_back();
    if (s.empty()) s = "sub_" + Hex(fallbackVA);
    if (!IsIdentStart(s.front())) s = "sym_" + s;
    // Avoid implementation-reserved identifiers as well as language keywords.
    if (CKeywords().count(s) || s.rfind("__", 0) == 0 ||
        (s.size() > 1 && s[0] == '_' && std::isupper((unsigned char)s[1])))
        s = "ds_" + s;
    return s;
}

struct Writer {
    std::ostream& out;
    uint64_t bytes = 0;
    bool ok = true;

    void put(const std::string& s) {
        if (!ok) return;
        out.write(s.data(), (std::streamsize)s.size());
        ok = (bool)out;
        if (ok) bytes += (uint64_t)s.size();
    }
    void line(const std::string& s = {}) { put(s); put("\n"); }
};

void Publish(const CodeExportProgressFn& fn, CodeExportPhase phase,
             uint64_t current, uint64_t total, uint64_t functionVA, uint64_t bytes) {
    if (!fn) return;
    CodeExportProgress p;
    p.phase = phase; p.current = current; p.total = total;
    p.functionVA = functionVA; p.bytesWritten = bytes;
    fn(p);
}

CodeExportResult Failure(const CodeExportRequest& req, const std::string& message,
                         uint64_t bytes = 0, bool cancelled = false,
                         bool imageInvalidated = false) {
    CodeExportResult r;
    r.path = req.outputPath; r.message = message; r.bytesWritten = bytes;
    r.cancelled = cancelled;
    r.imageInvalidated = imageInvalidated;
    return r;
}

std::vector<CodeExportFunction> SortedFunctions(const CodeExportRequest& req) {
    std::vector<CodeExportFunction> f = req.functions;
    std::stable_sort(f.begin(), f.end(), [](const auto& a, const auto& b) {
        return a.address < b.address;
    });
    f.erase(std::unique(f.begin(), f.end(), [](const auto& a, const auto& b) {
        return a.address == b.address;
    }), f.end());
    return f;
}

std::vector<CodeExportFunction> SelectedFunctions(
    const CodeExportRequest& req, const std::vector<CodeExportFunction>& sorted) {
    std::vector<CodeExportFunction> f = sorted;
    if (req.scope == CodeExportScope::Function) {
        f.erase(std::remove_if(f.begin(), f.end(), [&](const auto& x) {
            return x.address != req.functionVA;
        }), f.end());
    }
    return f;
}

DecompileNameMap CompleteNames(const CodeExportRequest& req) {
    DecompileNameMap names;
    if (req.binary) {
        for (const auto& im : req.binary->imports())
            if (im.addressKnown && !im.name.empty())
                names[im.iatVA] = im.dll + "." + DemangleForLabel(im.name);
    }
    for (const auto& f : req.functions) if (!f.name.empty()) names[f.address] = f.name;
    for (const auto& global : req.typeRegistry.applications) names[global.address] = global.name;
    for (const auto& n : req.names) if (!n.second.empty()) names[n.first] = n.second;
    return names;
}

std::string FunctionDiscoveryMetadata(const CodeExportFunction& function) {
    std::string text = "seed=" + std::string(FunctionSeedKindName(function.seedKind)) +
                       "; boundary=" +
                       FunctionBoundaryConfidenceName(function.boundaryConfidence) +
                       "; ownership=" +
                       (function.ownershipTruncated ? "truncated" : "complete") +
                       "; chunks=" + std::to_string(function.chunks.size());
    if (!function.chunks.empty()) {
        text += " [";
        const size_t shown = std::min<size_t>(function.chunks.size(), 8);
        for (size_t i = 0; i < shown; ++i) {
            if (i) text += ", ";
            text += "0x" + Hex(function.chunks[i].address) + "+0x" +
                    Hex(function.chunks[i].size);
        }
        if (shown < function.chunks.size()) text += ", ...";
        text += "]";
    }
    return text;
}

uint64_t FunctionSpan(const BinaryFile& bin, const CodeExportFunction& f,
                      const std::vector<CodeExportFunction>& all) {
    size_t avail = 0;
    if (!bin.ptrFromVA(f.address, avail) || !avail) return 0;
    uint64_t span = f.size ? (uint64_t)f.size : (uint64_t)avail;
    auto it = std::upper_bound(all.begin(), all.end(), f.address,
        [](uint64_t va, const CodeExportFunction& x) { return va < x.address; });
    if (!f.size && it != all.end() && it->address > f.address)
        span = std::min(span, it->address - f.address);
    span = std::min<uint64_t>(span, (uint64_t)avail);
    span = std::min<uint64_t>(span, UINT64_MAX - f.address);
    return span;
}

struct AsmRange {
    uint64_t va = 0;
    uint64_t size = 0;
    std::string name;
};

std::vector<AsmRange> AssemblyRanges(const CodeExportRequest& req,
                                     const std::vector<CodeExportFunction>& selected,
                                     const std::vector<CodeExportFunction>& all) {
    std::vector<AsmRange> ranges;
    if (!req.binary) return ranges;
    if (req.scope == CodeExportScope::Function) {
        if (selected.empty()) return ranges;
        const CodeExportFunction& function = selected.front();
        if (!function.chunks.empty()) {
            for (size_t i = 0; i < function.chunks.size(); ++i) {
                const FunctionChunk& chunk = function.chunks[i];
                size_t available = 0;
                if (!chunk.size || !req.binary->ptrFromVA(chunk.address, available)) continue;
                const uint64_t span = std::min<uint64_t>(chunk.size, available);
                if (!span) continue;
                std::string name = function.name;
                if (function.chunks.size() > 1)
                    name += " chunk " + std::to_string(i + 1) + "/" +
                            std::to_string(function.chunks.size());
                ranges.push_back({chunk.address, span, std::move(name)});
            }
        } else {
            uint64_t span = FunctionSpan(*req.binary, function, all);
            if (span) ranges.push_back({function.address, span, function.name});
        }
        return ranges;
    }
    for (const Section& s : req.binary->sections()) {
        if (!s.executable || !s.rawSize) continue;
        if (s.virtualAddress > UINT64_MAX - req.binary->imageBase()) continue;
        uint64_t va = req.binary->imageBase() + s.virtualAddress;
        size_t avail = 0;
        if (!req.binary->ptrFromVA(va, avail) || !avail) continue;
        uint64_t n = std::min<uint64_t>(s.rawSize, (uint64_t)avail);
        if (n) ranges.push_back({ va, n, s.name });
    }
    std::sort(ranges.begin(), ranges.end(), [](const auto& a, const auto& b) { return a.va < b.va; });
    return ranges;
}

std::string BytesFor(const uint8_t* p, size_t n) {
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        char b[4]; std::snprintf(b, sizeof(b), "%02X", p[i]);
        if (i) s += ' ';
        s += b;
    }
    return s;
}

std::string DbOperandsFor(const uint8_t* p, size_t n) {
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        char b[8]; std::snprintf(b, sizeof(b), "0x%02X", p[i]);
        if (i) s += ", ";
        s += b;
    }
    return s;
}

CodeExportResult GenerateAssembly(const CodeExportRequest& req, IDisassembler& dis,
                                  Writer& w, const CodeExportCancelFn& cancelled,
                                  const CodeExportProgressFn& progress) {
    const auto all = SortedFunctions(req);
    const auto selected = SelectedFunctions(req, all);
    if (req.scope == CodeExportScope::Function && selected.empty())
        return Failure(req, "The selected function was not present in the export snapshot.");
    const auto ranges = AssemblyRanges(req, selected, all);
    if (ranges.empty()) return Failure(req, "No file-backed executable bytes are available to export.");

    DecompileNameMap names = CompleteNames(req);
    std::map<uint64_t, std::string> labels;
    std::unordered_set<std::string> usedLabels;
    for (const auto& f : all) {
        auto it = names.find(f.address);
        std::string label = SanitizeIdentifier(it == names.end() ? f.name : it->second, f.address);
        if (!usedLabels.insert(label).second) {
            label += "_" + Hex(f.address);
            unsigned suffix = 2;
            while (!usedLabels.insert(label).second) label += "_" + std::to_string(suffix++);
        }
        labels[f.address] = std::move(label);
    }

    uint64_t total = 0;
    for (const auto& r : ranges) total += r.size;
    const unsigned aw = req.binary->is64Bit() ? 16u : 8u;
    w.line(req.hideToolSignatures ? "; Assembly export" : "; DisasmStudio assembly export");
    w.line("; Source: " + OneLine(req.sourceName.empty() ? req.binary->path() : req.sourceName));
    w.line("; Architecture: " + std::string(ArchName(req.arch)));
    w.line("; Decoder: " + std::string(dis.engineName()));
    w.line();

    uint64_t done = 0;
    Publish(progress, CodeExportPhase::Assembly, done, total, 0, w.bytes);
    for (const AsmRange& r : ranges) {
        if (cancelled && cancelled())
            return Failure(req, "Export cancelled; the destination was left unchanged.", w.bytes, true);
        w.line("; -----------------------------------------------------------------------------");
        w.line("; " + (r.name.empty() ? std::string("executable range") : r.name) +
               " [0x" + Hex(r.va) + ", 0x" + Hex(r.va + r.size) + ")");
        size_t avail = 0;
        const uint8_t* p = req.binary->ptrFromVA(r.va, avail);
        if (!p) continue;
        size_t off = 0;
        const size_t limit = (size_t)std::min<uint64_t>(r.size, (uint64_t)avail);
        while (off < limit) {
            if ((off & 0x3ffu) == 0) {
                if (cancelled && cancelled())
                    return Failure(req, "Export cancelled; the destination was left unchanged.",
                                   w.bytes, true);
                if (req.expectedImageRevision &&
                    req.binary->imageRevision() != req.expectedImageRevision)
                    return Failure(req, "Export stopped because the binary image changed.",
                                   w.bytes, false, true);
                Publish(progress, CodeExportPhase::Assembly, done + off, total, 0, w.bytes);
            }
            uint64_t va = 0;
            if (!CheckedAddressAdd(r.va, static_cast<uint64_t>(off), va))
                return Failure(req, "Export stopped at an overflowing virtual address.", w.bytes);
            auto lab = labels.find(va);
            if (lab != labels.end()) {
                w.line();
                auto metadata = std::lower_bound(
                    all.begin(), all.end(), va,
                    [](const CodeExportFunction& function, uint64_t address) {
                        return function.address < address;
                    });
                if (metadata != all.end() && metadata->address == va)
                    w.line("    ; Discovery: " + FunctionDiscoveryMetadata(*metadata));
                w.line(lab->second + ":");
            }
            auto uc = req.comments.find(va);
            if (uc != req.comments.end() && !uc->second.empty()) w.line("    ; " + OneLine(uc->second));

            Instruction in;
            if (!dis.decodeOne(p + off, limit - off, va, in) || !in.length || in.length > limit - off) {
                const size_t step = std::min<size_t>(
                    limit - off, std::max<uint32_t>(1, dis.invalidDecodeWidth()));
                w.line("    " + Hex(va, aw) + "  " + BytesFor(p + off, step) +
                       "                    db " + DbOperandsFor(p + off, step) + " ; decode failure");
                off += step;
                continue;
            }
            std::string bytes = in.bytes.empty() ? BytesFor(p + off, in.length) : in.bytes;
            if (bytes.size() < 24) bytes.append(24 - bytes.size(), ' ');
            std::string line = "    " + Hex(va, aw) + "  " + bytes + "  " + InstructionText(in);
            std::string comment = in.comment;
            if (uc != req.comments.end() && !uc->second.empty()) {
                if (!comment.empty()) comment += " | ";
                comment += OneLine(uc->second);
            }
            if (HasBranchTarget(in)) {
                auto targetName = labels.find(in.branchTarget);
                if (targetName != labels.end()) {
                    if (!comment.empty()) comment += " | ";
                    comment += "target " + targetName->second;
                }
            }
            if (!comment.empty()) line += " ; " + OneLine(comment);
            w.line(line);
            off += in.length;
            if (!w.ok) return Failure(req, "Writing the export stream failed.", w.bytes);
        }
        done += limit;
    }
    Publish(progress, CodeExportPhase::Assembly, total, total, 0, w.bytes);
    CodeExportResult out; out.success = true; out.path = req.outputPath;
    out.bytesWritten = w.bytes; out.message = "Assembly export generated successfully.";
    return out;
}

std::vector<std::string> SplitLines(const std::string& s) {
    std::vector<std::string> out;
    size_t p = 0;
    while (p < s.size()) {
        size_t e = s.find('\n', p);
        if (e == std::string::npos) e = s.size();
        std::string line = s.substr(p, e - p);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        out.push_back(std::move(line));
        p = e == s.size() ? e : e + 1;
    }
    return out;
}

void ReplaceAll(std::string& s, const std::string& a, const std::string& b) {
    if (a.empty()) return;
    for (size_t p = s.find(a); p != std::string::npos; p = s.find(a, p + b.size()))
        s.replace(p, a.size(), b);
}

void ReplaceBoundedPhrase(std::string& text, const std::string& from,
                          const std::string& to) {
    for (size_t at = text.find(from); at != std::string::npos;
         at = text.find(from, at + to.size())) {
        const size_t end = at + from.size();
        if ((at && IsIdentChar(text[at - 1])) ||
            (end < text.size() && IsIdentChar(text[end])))
            continue;
        text.replace(at, from.size(), to);
    }
}

void ReplaceIdentifierToken(std::string& text, const std::string& from,
                            const std::string& to) {
    for (size_t i = 0; i < text.size();) {
        if (!IsIdentStart(text[i])) { ++i; continue; }
        const size_t begin = i++;
        while (i < text.size() && IsIdentChar(text[i])) ++i;
        if (text.compare(begin, i - begin, from) != 0) continue;
        text.replace(begin, i - begin, to);
        i = begin + to.size();
    }
}

void ReplaceCallableToken(std::string& text, const std::string& from,
                          const std::string& to) {
    for (size_t i = 0; i < text.size();) {
        if (!IsIdentStart(text[i])) { ++i; continue; }
        const size_t begin = i++;
        while (i < text.size() && IsIdentChar(text[i])) ++i;
        size_t next = i;
        while (next < text.size() && std::isspace((unsigned char)text[next])) ++next;
        if (text.compare(begin, i - begin, from) != 0 ||
            next >= text.size() || text[next] != '(')
            continue;
        text.replace(begin, i - begin, to);
        i = begin + to.size();
    }
}

void NormalizeCompilableCodeSpan(std::string& code) {
    ReplaceBoundedPhrase(code, "unsigned __int64", "uint64_t");
    ReplaceBoundedPhrase(code, "unsigned __int32", "uint32_t");
    ReplaceBoundedPhrase(code, "unsigned __int16", "uint16_t");
    ReplaceBoundedPhrase(code, "unsigned __int8",  "uint8_t");
    ReplaceBoundedPhrase(code, "signed __int64", "int64_t");
    ReplaceBoundedPhrase(code, "signed __int32", "int32_t");
    ReplaceBoundedPhrase(code, "signed __int16", "int16_t");
    ReplaceBoundedPhrase(code, "signed __int8",  "int8_t");
    ReplaceIdentifierToken(code, "__int64", "ds_word_t");
    ReplaceIdentifierToken(code, "__int32", "int32_t");
    ReplaceIdentifierToken(code, "__int16", "int16_t");
    ReplaceIdentifierToken(code, "__int8",  "int8_t");
    ReplaceCallableToken(code, "_rotl", "ds_rotl");
    ReplaceCallableToken(code, "_rotr", "ds_rotr");
    ReplaceCallableToken(code, "bswap", "ds_bswap");
    ReplaceAll(code, "*(", "DS_MEM(");
    ReplaceAll(code, "&(", "DS_ADDR(");
}

std::string NormalizeCompilableCodeLine(const std::string& line,
                                        bool& insideBlockComment,
                                        bool& hasCode) {
    std::string out;
    out.reserve(line.size() + 16);
    hasCode = false;
    size_t cursor = 0;
    size_t i = 0;
    auto appendCode = [&](size_t end) {
        std::string code = line.substr(cursor, end - cursor);
        if (code.find_first_not_of(" \t\r\n") != std::string::npos)
            hasCode = true;
        NormalizeCompilableCodeSpan(code);
        out += code;
    };

    if (insideBlockComment) {
        const size_t close = line.find("*/");
        if (close == std::string::npos) return line;
        out.append(line, 0, close + 2);
        i = close + 2;
        cursor = i;
        insideBlockComment = false;
    }

    while (i < line.size()) {
        if (i + 1 < line.size() && line[i] == '/' && line[i + 1] == '/') {
            appendCode(i);
            out.append(line, i, std::string::npos);
            return out;
        }
        if (i + 1 < line.size() && line[i] == '/' && line[i + 1] == '*') {
            appendCode(i);
            const size_t close = line.find("*/", i + 2);
            if (close == std::string::npos) {
                out.append(line, i, std::string::npos);
                insideBlockComment = true;
                return out;
            }
            out.append(line, i, close + 2 - i);
            i = close + 2;
            cursor = i;
            continue;
        }
        if (line[i] == '"' || line[i] == '\'') {
            appendCode(i);
            const char quote = line[i];
            const size_t begin = i++;
            bool escape = false;
            while (i < line.size()) {
                const char c = line[i++];
                if (escape) escape = false;
                else if (c == '\\') escape = true;
                else if (c == quote) break;
            }
            out.append(line, begin, i - begin);
            cursor = i;
            continue;
        }
        ++i;
    }
    appendCode(line.size());
    return out;
}

bool SimpleDeclaration(const std::string& t, std::string& var) {
    if (t.empty() || t.back() != ';' || t.find('=') != std::string::npos ||
        t.find('(') != std::string::npos || t.find(',') != std::string::npos) return false;
    static const char* prefixes[] = {
        "int ", "void *", "ds_word_t ", "int8_t ", "uint8_t ", "int16_t ",
        "uint16_t ", "int32_t ", "uint32_t ", "int64_t ", "uint64_t "
    };
    bool type = false;
    for (const char* p : prefixes) if (t.rfind(p, 0) == 0) { type = true; break; }
    if (!type) return false;
    size_t end = t.size() - 1;
    while (end && std::isspace((unsigned char)t[end - 1])) --end;
    size_t begin = end;
    while (begin && IsIdentChar(t[begin - 1])) --begin;
    if (begin == end || !IsIdentStart(t[begin])) return false;
    var = t.substr(begin, end - begin);
    return true;
}

std::vector<std::string> CodeIdentifiers(const std::string& line) {
    std::vector<std::string> out;
    bool quote = false, chr = false, escape = false;
    for (size_t i = 0; i < line.size();) {
        if (!quote && !chr && i + 1 < line.size() && line[i] == '/' &&
            (line[i + 1] == '/' || line[i + 1] == '*')) break;
        char c = line[i];
        if (quote || chr) {
            if (escape) escape = false;
            else if (c == '\\') escape = true;
            else if ((quote && c == '"') || (chr && c == '\'')) { quote = chr = false; }
            ++i; continue;
        }
        if (c == '"') { quote = true; ++i; continue; }
        if (c == '\'') { chr = true; ++i; continue; }
        if (IsIdentStart(c) && (i == 0 || !IsIdentChar(line[i - 1]))) {
            size_t e = i + 1; while (e < line.size() && IsIdentChar(line[e])) ++e;
            out.push_back(line.substr(i, e - i)); i = e; continue;
        }
        ++i;
    }
    return out;
}

std::set<std::string> CalledIdentifiers(const std::string& line) {
    std::set<std::string> out;
    for (size_t i = 0; i < line.size();) {
        if (line[i] == '"' || (i + 1 < line.size() && line[i] == '/' && line[i + 1] == '/')) break;
        if (!IsIdentStart(line[i]) || (i && IsIdentChar(line[i - 1]))) { ++i; continue; }
        size_t e = i + 1; while (e < line.size() && IsIdentChar(line[e])) ++e;
        size_t p = e; while (p < line.size() && std::isspace((unsigned char)line[p])) ++p;
        if (p < line.size() && line[p] == '(') out.insert(line.substr(i, e - i));
        i = e;
    }
    return out;
}

struct SymbolTable {
    std::map<uint64_t, std::string> original;
    std::map<uint64_t, std::string> safe;
};

SymbolTable BuildSymbols(const CodeExportRequest& req) {
    SymbolTable t;
    if (req.binary) for (const auto& im : req.binary->imports())
        if (im.addressKnown && !im.name.empty())
            t.original[im.iatVA] = im.dll + "." + DemangleForLabel(im.name);
    for (const auto& f : req.functions) if (!f.name.empty()) t.original[f.address] = f.name;
    for (const auto& n : req.names) if (!n.second.empty()) t.original[n.first] = n.second;

    std::unordered_set<std::string> used = {
        "ds_word_t","ds_memory_cell","DS_MEM","DS_ADDR","DS_UNMODELED","DS_CALL_INDIRECT",
        "DS_UNKNOWN_VALUE","DS_UNKNOWN_FLOAT",
        "ds_rotl","ds_rotr","ds_bswap","LOBYTE","BYTE1","LOWORD","swap",
        "umullo8","umulhi8","umullo16","umulhi16","umullo32","umulhi32",
        "umullo64","umulhi64","smullo8","smulhi8","smullo16","smulhi16",
        "smullo32","smulhi32","smullo64","smulhi64","bool","true","false"
    };
    for (const auto& n : t.original) {
        std::string s = SanitizeIdentifier(n.second, n.first);
        if (!used.insert(s).second) {
            s += "_" + Hex(n.first);
            unsigned suffix = 2;
            while (!used.insert(s).second) s += "_" + std::to_string(suffix++);
        }
        t.safe[n.first] = std::move(s);
    }
    for (const auto& f : req.functions) if (!t.safe.count(f.address)) {
        std::string s = SanitizeIdentifier(f.name, f.address);
        if (!used.insert(s).second) {
            s += "_" + Hex(f.address);
            unsigned suffix = 2;
            while (!used.insert(s).second) s += "_" + std::to_string(suffix++);
        }
        t.safe[f.address] = s;
        t.original[f.address] = f.name.empty() ? "sub_" + Hex(f.address) : f.name;
    }
    return t;
}

struct CompiledFunction {
    uint64_t va = 0;
    std::string original, name;
    unsigned argCount = 0;
    std::vector<std::string> lines;
    std::set<std::string> variables, calls, gotos, labels;
};

struct CompilableParameter {
    std::string type;
    std::string declaration;
    std::string irName;
    std::string portableName;
    bool needsAlias = false;
    bool variadic = false;
};

enum class CompilableReturnKind {
    Word,
    Integer,
    Pointer,
    Floating,
    Void,
};

struct CompilablePrototype {
    bool supplied = false;
    bool explicitVoidParameters = false;
    bool unspecifiedParameters = false;
    bool variadic = false;
    bool returnsVoid = false;
    std::string returnType = "ds_word_t";
    CompilableReturnKind returnKind = CompilableReturnKind::Word;
    std::string callingConvention;
    std::string sourceText;
    std::vector<CompilableParameter> parameters;
    unsigned fixedParameterCount = 0;
};

bool TypeContainsWord(const std::string& type, const std::string& wanted) {
    for (size_t i = 0; i < type.size();) {
        if (!IsIdentStart(type[i])) { ++i; continue; }
        const size_t begin = i++;
        while (i < type.size() && IsIdentChar(type[i])) ++i;
        if (type.compare(begin, i - begin, wanted) == 0) return true;
    }
    return false;
}

CompilableReturnKind ClassifyCompilableReturn(const std::string& type) {
    if (type == "void") return CompilableReturnKind::Void;
    if (type.find('*') != std::string::npos) return CompilableReturnKind::Pointer;
    if (TypeContainsWord(type, "float") || TypeContainsWord(type, "double"))
        return CompilableReturnKind::Floating;
    if (type == "ds_word_t") return CompilableReturnKind::Word;
    return CompilableReturnKind::Integer;
}

std::string CollapseCWhitespace(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    bool pendingSpace = false;
    for (unsigned char c : input) {
        if (std::isspace(c)) {
            pendingSpace = !out.empty();
            continue;
        }
        if (pendingSpace && c != '*' && out.back() != '*') out.push_back(' ');
        pendingSpace = false;
        out.push_back((char)c);
    }
    return Trim(out);
}

std::string NormalizeMicrosoftIntegerTypes(std::string type) {
    ReplaceAll(type, "unsigned __int64", "uint64_t");
    ReplaceAll(type, "unsigned __int32", "uint32_t");
    ReplaceAll(type, "unsigned __int16", "uint16_t");
    ReplaceAll(type, "unsigned __int8",  "uint8_t");
    ReplaceAll(type, "signed __int64", "int64_t");
    ReplaceAll(type, "signed __int32", "int32_t");
    ReplaceAll(type, "signed __int16", "int16_t");
    ReplaceAll(type, "signed __int8",  "int8_t");
    ReplaceAll(type, "__int64", "int64_t");
    ReplaceAll(type, "__int32", "int32_t");
    ReplaceAll(type, "__int16", "int16_t");
    ReplaceAll(type, "__int8",  "int8_t");
    ReplaceAll(type, "__restrict__", "restrict");
    ReplaceAll(type, "__restrict", "restrict");
    return CollapseCWhitespace(type);
}

bool IsPortableCTypeWord(const std::string& word) {
    static const std::unordered_set<std::string> words = {
        "void","_Bool","bool","char","signed","unsigned","short","int","long",
        "float","double","const","volatile","restrict","wchar_t","size_t","ptrdiff_t",
        "int8_t","uint8_t","int16_t","uint16_t","int32_t","uint32_t","int64_t",
        "uint64_t","intptr_t","uintptr_t","intmax_t","uintmax_t","ds_word_t"
    };
    return words.count(word) != 0;
}

std::string PortableCType(std::string type) {
    type = NormalizeMicrosoftIntegerTypes(std::move(type));
    if (type.empty()) return {};
    for (size_t i = 0; i < type.size();) {
        if (std::isspace((unsigned char)type[i]) || type[i] == '*') { ++i; continue; }
        if (!IsIdentStart(type[i])) return {};
        size_t end = i + 1;
        while (end < type.size() && IsIdentChar(type[end])) ++end;
        if (!IsPortableCTypeWord(type.substr(i, end - i))) return {};
        i = end;
    }
    return type;
}

CompilableParameter CompilableParameterFor(std::string parameter, unsigned index) {
    CompilableParameter out;
    out.irName = "a" + std::to_string(index);
    out.portableName = "ds_param" + std::to_string(index);
    parameter = NormalizeMicrosoftIntegerTypes(std::move(parameter));
    if (parameter == "...") {
        out.declaration = "...";
        out.irName.clear();
        out.portableName.clear();
        out.variadic = true;
        return out;
    }

    struct IdentifierSpan { size_t begin, end; bool typeWord; };
    std::vector<IdentifierSpan> identifiers;
    unsigned typeWords = 0;
    for (size_t i = 0; i < parameter.size();) {
        if (!IsIdentStart(parameter[i])) { ++i; continue; }
        const size_t begin = i++;
        while (i < parameter.size() && IsIdentChar(parameter[i])) ++i;
        const bool typeWord = IsPortableCTypeWord(parameter.substr(begin, i - begin));
        identifiers.push_back({ begin, i, typeWord });
        if (typeWord) ++typeWords;
    }

    std::vector<IdentifierSpan> names;
    for (const IdentifierSpan& identifier : identifiers)
        if (!identifier.typeWord) names.push_back(identifier);
    std::string type = parameter;
    if (names.size() == 1 && typeWords) {
        type.erase(names.front().begin, names.front().end - names.front().begin);
    } else if (!names.empty()) {
        type.clear();
    }
    type = PortableCType(std::move(type));
    if (type.empty() || type == "void") {
        // Legacy name-only signatures (`__int64 (a1)`) and unsupported user
        // types retain the old word-sized, self-contained export behavior.
        out.type = "ds_word_t";
        out.declaration = out.type + " " + out.irName;
        out.portableName = out.irName;
        return out;
    }

    out.type = std::move(type);
    out.declaration = out.type + " " + out.portableName;
    out.needsAlias = true;
    return out;
}

CompilablePrototype BuildCompilablePrototype(const CodeExportFunction& metadata,
                                              const std::string& safeName) {
    FunctionPrototype parsed;
    const FunctionPrototype* prototype = metadata.prototype.get();
    if (!prototype && !metadata.signature.empty() &&
        ParseFunctionPrototype(metadata.signature, parsed))
        prototype = &parsed;

    CompilablePrototype out;
    out.callingConvention = !metadata.callingConvention.empty()
        ? metadata.callingConvention
        : (prototype ? prototype->callingConvention : std::string());
    if (!prototype) return out;

    out.supplied = true;
    out.returnType = PortableCType(prototype->returnType);
    if (out.returnType.empty()) out.returnType = "ds_word_t";
    out.returnKind = ClassifyCompilableReturn(out.returnType);
    out.returnsVoid = out.returnKind == CompilableReturnKind::Void;
    out.explicitVoidParameters = prototype->explicitVoidParameters;
    out.unspecifiedParameters = !prototype->explicitVoidParameters &&
                                prototype->parameters.empty();

    FunctionPrototype displayed = *prototype;
    displayed.callingConvention = out.callingConvention;
    out.sourceText = FormatFunctionPrototype(displayed, safeName);
    unsigned parameterIndex = 1;
    bool invalidParameters = out.explicitVoidParameters && !prototype->parameters.empty();
    for (size_t i = 0; i < prototype->parameters.size(); ++i) {
        const std::string& parameter = prototype->parameters[i];
        CompilableParameter converted =
            CompilableParameterFor(parameter, parameterIndex);
        if (converted.variadic) {
            out.variadic = true;
            if (!out.fixedParameterCount || i + 1 != prototype->parameters.size())
                invalidParameters = true;
        } else {
            ++out.fixedParameterCount;
            ++parameterIndex;
        }
        out.parameters.push_back(std::move(converted));
    }
    if (invalidParameters) {
        // ISO C requires at least one fixed parameter before `...`. Malformed
        // structural models fail closed to an unspecified parameter list; the
        // exact analyst text remains in the adjacent prototype comment.
        out.parameters.clear();
        out.fixedParameterCount = 0;
        out.explicitVoidParameters = false;
        out.unspecifiedParameters = true;
        out.variadic = false;
    }
    return out;
}

std::string CompilableParameterList(const CompilablePrototype& prototype,
                                    unsigned inferredArguments) {
    if (!prototype.supplied) {
        if (!inferredArguments) return "void";
        std::string out;
        for (unsigned a = 1; a <= inferredArguments; ++a) {
            if (!out.empty()) out += ", ";
            out += "ds_word_t a" + std::to_string(a);
        }
        return out;
    }
    if (prototype.explicitVoidParameters) return "void";
    if (prototype.unspecifiedParameters) return {};
    std::string out;
    for (const CompilableParameter& parameter : prototype.parameters) {
        if (!out.empty()) out += ", ";
        out += parameter.declaration;
    }
    return out;
}

std::string CompilableDeclaration(const CompiledFunction& function,
                                  const CompilablePrototype& prototype) {
    return "static " + prototype.returnType + " " + function.name + "(" +
           CompilableParameterList(prototype, function.argCount) + ")";
}

size_t MatchingCallParen(const std::string& text, size_t open) {
    unsigned depth = 0;
    bool quote = false, character = false, escape = false;
    bool blockComment = false;
    for (size_t i = open; i < text.size(); ++i) {
        const char c = text[i];
        if (quote || character) {
            if (escape) escape = false;
            else if (c == '\\') escape = true;
            else if ((quote && c == '"') || (character && c == '\''))
                quote = character = false;
            continue;
        }
        if (blockComment) {
            if (c == '*' && i + 1 < text.size() && text[i + 1] == '/') {
                blockComment = false;
                ++i;
            }
            continue;
        }
        if (c == '/' && i + 1 < text.size()) {
            if (text[i + 1] == '/') return std::string::npos;
            if (text[i + 1] == '*') {
                blockComment = true;
                ++i;
                continue;
            }
        }
        if (c == '"') { quote = true; continue; }
        if (c == '\'') { character = true; continue; }
        if (c == '(') ++depth;
        else if (c == ')' && depth && !--depth) return i;
    }
    return std::string::npos;
}

std::vector<std::string> SplitCallArguments(const std::string& text) {
    std::vector<std::string> out;
    if (Trim(text).empty()) return out;
    unsigned paren = 0, bracket = 0, brace = 0;
    bool quote = false, character = false, escape = false;
    bool blockComment = false;
    size_t begin = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (quote || character) {
            if (escape) escape = false;
            else if (c == '\\') escape = true;
            else if ((quote && c == '"') || (character && c == '\''))
                quote = character = false;
            continue;
        }
        if (blockComment) {
            if (c == '*' && i + 1 < text.size() && text[i + 1] == '/') {
                blockComment = false;
                ++i;
            }
            continue;
        }
        if (c == '/' && i + 1 < text.size()) {
            if (text[i + 1] == '/') break;
            if (text[i + 1] == '*') {
                blockComment = true;
                ++i;
                continue;
            }
        }
        if (c == '"') { quote = true; continue; }
        if (c == '\'') { character = true; continue; }
        if (c == '(') ++paren;
        else if (c == ')' && paren) --paren;
        else if (c == '[') ++bracket;
        else if (c == ']' && bracket) --bracket;
        else if (c == '{') ++brace;
        else if (c == '}' && brace) --brace;
        else if (c == ',' && !paren && !bracket && !brace) {
            out.push_back(Trim(text.substr(begin, i - begin)));
            begin = i + 1;
        }
    }
    out.push_back(Trim(text.substr(begin)));
    return out;
}

using CompilableCalleeMap =
    std::unordered_map<std::string, const CompilablePrototype*>;

std::string NormalizeKnownCalls(const std::string& text,
                                const CompilableCalleeMap& callees);
std::string NormalizeKnownCalls(const std::string& text,
                                const CompilableCalleeMap& callees,
                                bool& insideBlockComment);

std::string UnknownWordValue(const std::string& reason) {
    return "DS_UNKNOWN_VALUE(\"" + EscapeCString(reason) + "\")";
}

std::string FloatingReturnReason(const std::string& name) {
    return "floating return from " + name + " cannot be represented as ds_word_t";
}

std::string BuildKnownCall(const std::string& name, const std::string& rawArguments,
                           const CompilablePrototype& prototype,
                           const CompilableCalleeMap& callees,
                           bool valueContext) {
    std::vector<std::string> arguments = SplitCallArguments(rawArguments);
    for (std::string& argument : arguments)
        argument = NormalizeKnownCalls(argument, callees);

    std::vector<std::string> surplus;
    if (prototype.supplied && !prototype.unspecifiedParameters) {
        std::vector<std::string> normalized;
        normalized.reserve(std::max<size_t>(arguments.size(),
                                            prototype.fixedParameterCount));
        size_t argumentIndex = 0;
        for (const CompilableParameter& parameter : prototype.parameters) {
            if (parameter.variadic) continue;
            const std::string argument = argumentIndex < arguments.size()
                ? arguments[argumentIndex]
                : UnknownWordValue("missing argument " +
                    std::to_string(argumentIndex + 1) + " for " + name);
            normalized.push_back("(" + parameter.type + ")(uintptr_t)(" +
                                 argument + ")");
            ++argumentIndex;
        }
        if (prototype.variadic) {
            while (argumentIndex < arguments.size())
                normalized.push_back(arguments[argumentIndex++]);
        } else {
            while (argumentIndex < arguments.size())
                surplus.push_back(arguments[argumentIndex++]);
        }
        arguments = std::move(normalized);
    }

    std::string call = name + "(";
    for (size_t i = 0; i < arguments.size(); ++i) {
        if (i) call += ", ";
        call += arguments[i];
    }
    call += ")";
    if (!surplus.empty()) {
        std::string sequenced = "(";
        for (const std::string& expression : surplus)
            sequenced += "(void)(" + expression + "), ";
        call = sequenced + call + ")";
    }
    if (!valueContext) return call;

    switch (prototype.returnKind) {
        case CompilableReturnKind::Void:
            return "(" + call + ", (ds_word_t)0)";
        case CompilableReturnKind::Pointer:
            return "(ds_word_t)(uintptr_t)(" + call + ")";
        case CompilableReturnKind::Integer:
            return "(ds_word_t)(" + call + ")";
        case CompilableReturnKind::Floating:
            return "(" + call + ", " +
                   UnknownWordValue(FloatingReturnReason(name)) + ")";
        case CompilableReturnKind::Word:
        default:
            return call;
    }
}

std::string NormalizeKnownCalls(const std::string& text,
                                const CompilableCalleeMap& callees,
                                bool& insideBlockComment) {
    std::string out;
    out.reserve(text.size() + 32);
    size_t i = 0;
    if (insideBlockComment) {
        const size_t close = text.find("*/");
        if (close == std::string::npos) return text;
        out.append(text, 0, close + 2);
        i = close + 2;
        insideBlockComment = false;
    }
    for (; i < text.size();) {
        if (i + 1 < text.size() && text[i] == '/' && text[i + 1] == '/') {
            out.append(text, i, std::string::npos);
            break;
        }
        if (i + 1 < text.size() && text[i] == '/' && text[i + 1] == '*') {
            const size_t close = text.find("*/", i + 2);
            const size_t end = close == std::string::npos ? text.size()
                                                           : close + 2;
            out.append(text, i, end - i);
            i = end;
            if (close == std::string::npos) insideBlockComment = true;
            continue;
        }
        if (text[i] == '"' || text[i] == '\'') {
            const char quote = text[i];
            const size_t begin = i++;
            bool escape = false;
            while (i < text.size()) {
                const char c = text[i++];
                if (escape) escape = false;
                else if (c == '\\') escape = true;
                else if (c == quote) break;
            }
            out.append(text, begin, i - begin);
            continue;
        }
        if (!IsIdentStart(text[i]) || (i && IsIdentChar(text[i - 1]))) {
            out.push_back(text[i++]);
            continue;
        }
        const size_t begin = i++;
        while (i < text.size() && IsIdentChar(text[i])) ++i;
        const std::string name = text.substr(begin, i - begin);
        size_t open = i;
        while (open < text.size() && std::isspace((unsigned char)text[open])) ++open;
        const auto found = callees.find(name);
        size_t prior = begin;
        while (prior && std::isspace((unsigned char)text[prior - 1])) --prior;
        const bool memberAccess =
            (prior && text[prior - 1] == '.') ||
            (prior >= 2 && text[prior - 2] == '-' && text[prior - 1] == '>');
        if (found == callees.end() || memberAccess || open >= text.size() ||
            text[open] != '(') {
            out.append(text, begin, i - begin);
            continue;
        }
        const size_t close = MatchingCallParen(text, open);
        if (close == std::string::npos) {
            out.append(text, begin, i - begin);
            continue;
        }
        out += BuildKnownCall(name, text.substr(open + 1, close - open - 1),
                              *found->second, callees, true);
        i = close + 1;
    }
    return out;
}

std::string NormalizeKnownCalls(const std::string& text,
                                const CompilableCalleeMap& callees) {
    bool insideBlockComment = false;
    return NormalizeKnownCalls(text, callees, insideBlockComment);
}

void NormalizeInternalCalls(std::vector<CompiledFunction>& functions,
                            const std::vector<CompilablePrototype>& prototypes) {
    CompilableCalleeMap callees;
    for (size_t i = 0; i < functions.size(); ++i)
        callees.emplace(functions[i].name, &prototypes[i]);
    for (CompiledFunction& function : functions) {
        std::vector<std::string> normalized;
        normalized.reserve(function.lines.size());
        bool insideBlockComment = false;
        for (const std::string& line : function.lines)
            normalized.push_back(NormalizeKnownCalls(
                line, callees, insideBlockComment));
        function.lines = std::move(normalized);
    }
}

bool IsArg(const std::string& s, unsigned& number) {
    if (s.size() < 2 || s[0] != 'a') return false;
    unsigned n = 0;
    for (size_t i = 1; i < s.size(); ++i) {
        if (!std::isdigit((unsigned char)s[i])) return false;
        n = n * 10 + (unsigned)(s[i] - '0');
    }
    number = n; return n != 0 && n <= 64;
}

// LOBYTE/BYTE1/LOWORD are useful, read-only pseudo-C views.  When the
// decompiler uses one as an lvalue, lower it to an ordinary full-register
// update so the exported translation unit remains strictly conforming C.
// Restrict the rewrite to a single identifier target and a plain assignment;
// anything more complex remains visible for the normal unmodeled fallback.
bool RewritePartialRegisterAssignment(std::string& line) {
    struct PartialWrite {
        const char* name;
        const char* clearMask;
        const char* valueMask;
        unsigned shift;
    };
    static constexpr PartialWrite writes[] = {
        { "LOBYTE", "0xffu",   "0xffu",   0 },
        { "BYTE1",  "0xff00u", "0xffu",   8 },
        { "LOWORD", "0xffffu", "0xffffu", 0 },
    };

    const size_t first = line.find_first_not_of(" \t");
    if (first == std::string::npos) return false;
    for (const PartialWrite& write : writes) {
        const size_t nameLength = std::strlen(write.name);
        if (line.compare(first, nameLength, write.name) != 0 ||
            first + nameLength >= line.size() || line[first + nameLength] != '(')
            continue;

        const size_t targetBegin = first + nameLength + 1;
        const size_t close = line.find(')', targetBegin);
        if (close == std::string::npos) return false;
        const std::string target = Trim(line.substr(targetBegin, close - targetBegin));
        if (target.empty() || !IsIdentStart(target.front()) ||
            !std::all_of(target.begin() + 1, target.end(), IsIdentChar))
            return false;

        size_t equals = close + 1;
        while (equals < line.size() && std::isspace((unsigned char)line[equals])) ++equals;
        if (equals >= line.size() || line[equals] != '=' ||
            (equals + 1 < line.size() && line[equals + 1] == '='))
            return false;

        size_t rhsBegin = equals + 1;
        while (rhsBegin < line.size() && std::isspace((unsigned char)line[rhsBegin])) ++rhsBegin;
        size_t semicolon = std::string::npos;
        unsigned parentheses = 0;
        bool quote = false, character = false, escape = false;
        for (size_t p = rhsBegin; p < line.size(); ++p) {
            const char c = line[p];
            if (quote || character) {
                if (escape) escape = false;
                else if (c == '\\') escape = true;
                else if ((quote && c == '"') || (character && c == '\''))
                    quote = character = false;
                continue;
            }
            if (c == '"') { quote = true; continue; }
            if (c == '\'') { character = true; continue; }
            if (c == '(') { ++parentheses; continue; }
            if (c == ')' && parentheses) { --parentheses; continue; }
            if (c == ';' && !parentheses) { semicolon = p; break; }
        }
        if (semicolon == std::string::npos) return false;
        const std::string rhs = Trim(line.substr(rhsBegin, semicolon - rhsBegin));
        if (rhs.empty()) return false;

        const std::string indent = line.substr(0, first);
        std::string replacement = indent + target +
            " = (ds_word_t)(((ds_word_t)(" + target + ") & ~(ds_word_t)" +
            write.clearMask + ") | ";
        if (write.shift)
            replacement += "(((ds_word_t)(" + rhs + ") & (ds_word_t)" +
                           write.valueMask + ") << " + std::to_string(write.shift) + "u)";
        else
            replacement += "((ds_word_t)(" + rhs + ") & (ds_word_t)" +
                           write.valueMask + ")";
        replacement += ");";
        replacement += line.substr(semicolon + 1);
        line = std::move(replacement);
        return true;
    }
    return false;
}

std::string UnknownFloatingValue(const CompilablePrototype& prototype,
                                 const std::string& reason) {
    return "(" + prototype.returnType + ")DS_UNKNOWN_FLOAT(\"" +
           EscapeCString(reason) + "\")";
}

std::string MissingFunctionReturn(const CompilablePrototype& prototype,
                                  const std::string& functionName) {
    const std::string reason = "missing return value for " + functionName;
    switch (prototype.returnKind) {
        case CompilableReturnKind::Void:
            return {};
        case CompilableReturnKind::Pointer:
            return "(" + prototype.returnType + ")(uintptr_t)" +
                   UnknownWordValue(reason);
        case CompilableReturnKind::Integer:
            return "(" + prototype.returnType + ")" + UnknownWordValue(reason);
        case CompilableReturnKind::Floating:
            return UnknownFloatingValue(prototype, reason);
        case CompilableReturnKind::Word:
        default:
            return UnknownWordValue(reason);
    }
}

std::string ConvertRecoveredReturn(const CompilablePrototype& prototype,
                                   const std::string& functionName,
                                   const std::string& expression) {
    switch (prototype.returnKind) {
        case CompilableReturnKind::Void:
            return expression;
        case CompilableReturnKind::Pointer:
            return "(" + prototype.returnType + ")(uintptr_t)(" + expression + ")";
        case CompilableReturnKind::Integer:
            return "(" + prototype.returnType + ")(" + expression + ")";
        case CompilableReturnKind::Floating:
            return "((void)(" + expression + "), " +
                   UnknownFloatingValue(prototype,
                       "floating return value for " + functionName + " is unmodeled") + ")";
        case CompilableReturnKind::Word:
        default:
            return expression;
    }
}

bool ParseReturnStatement(const std::string& text,
                          std::string& expression,
                          std::string& trailing) {
    if (text.compare(0, 6, "return") != 0 ||
        (text.size() > 6 && text[6] != ';' &&
         !std::isspace(static_cast<unsigned char>(text[6]))))
        return false;

    bool quote = false, character = false, escape = false;
    bool blockComment = false;
    for (size_t i = 6; i < text.size(); ++i) {
        const char c = text[i];
        if (quote || character) {
            if (escape) escape = false;
            else if (c == '\\') escape = true;
            else if ((quote && c == '"') || (character && c == '\''))
                quote = character = false;
            continue;
        }
        if (blockComment) {
            if (c == '*' && i + 1 < text.size() && text[i + 1] == '/') {
                blockComment = false;
                ++i;
            }
            continue;
        }
        if (c == '/' && i + 1 < text.size()) {
            if (text[i + 1] == '/') return false;
            if (text[i + 1] == '*') {
                blockComment = true;
                ++i;
                continue;
            }
        }
        if (c == '"') { quote = true; continue; }
        if (c == '\'') { character = true; continue; }
        if (c != ';') continue;
        expression = Trim(text.substr(6, i - 6));
        trailing = text.substr(i + 1);
        return true;
    }
    return false;
}

CompiledFunction NormalizeFunction(uint64_t va, const std::string& original,
                                   const std::string& name, const DecompResult& pseudo,
                                   const CompilablePrototype& prototype) {
    CompiledFunction f; f.va = va; f.original = original; f.name = name;
    std::vector<std::string> lines = SplitLines(pseudo.text);
    // The decompiler emits a header, an outer "{", the body, and an outer "}".
    // Completeness diagnostics may precede the header, so locate the structural
    // brace instead of assuming the first two lines are always header + brace.
    size_t begin = lines.size();
    for (size_t i = 0; i < lines.size(); ++i) {
        if (Trim(lines[i]) == "{") { begin = i + 1; break; }
    }
    size_t end = lines.size();
    while (end > begin && Trim(lines[end - 1]).empty()) --end;
    if (end > begin && Trim(lines[end - 1]) == "}") --end;

    // Keep explicit incompleteness warnings visible in compilable output without
    // accidentally treating the decompiler's function header as a statement.
    for (size_t i = 0; i < lines.size() && i + 1 < begin; ++i)
        if (Trim(lines[i]).rfind("// WARNING:", 0) == 0)
            f.lines.push_back("    " + Trim(lines[i]));

    bool insideBlockComment = false;
    for (size_t i = begin; i < end; ++i) {
        std::string line = lines[i];
        std::string indent = line.substr(0, line.find_first_not_of(" \t"));
        std::string t = Trim(line);
        if (t.empty()) { f.lines.push_back({}); continue; }

        // Raw fallback instructions are descriptive text, not C lexical input.
        // Quote the complete line before interpreting comment delimiters that
        // may legitimately occur in an operand string.
        if (t.rfind("__asm", 0) == 0) {
            f.lines.push_back(indent + "DS_UNMODELED(\"" +
                              EscapeCString(t) + "\");");
            continue;
        }

        bool hasCode = false;
        line = NormalizeCompilableCodeLine(line, insideBlockComment, hasCode);
        if (!hasCode) {
            f.lines.push_back(std::move(line));
            continue;
        }
        RewritePartialRegisterAssignment(line);
        t = Trim(line);

        std::string decl;
        if (SimpleDeclaration(t, decl)) { f.variables.insert(decl); continue; }
        if (t.find("(*") != std::string::npos) {
            f.lines.push_back(indent + "DS_UNMODELED(\"" + EscapeCString(t) + "\");");
            continue;
        }
        // Register-pair pseudo assignments such as rdx:rax are descriptive but not C.
        size_t colon = t.find(':');
        if (colon != std::string::npos && t.rfind("case ", 0) != 0 && t != "default:" &&
            t.back() != ':' && t.find('?') == std::string::npos) {
            f.lines.push_back(indent + "DS_UNMODELED(\"" + EscapeCString(t) + "\");");
            continue;
        }
        std::string returnExpression, returnTrailing;
        if (ParseReturnStatement(t, returnExpression, returnTrailing)) {
            const std::string suffix = ";" + returnTrailing;
            if (returnExpression.empty()) {
                line = prototype.returnsVoid ? indent + "return" + suffix
                                             : indent + "return " +
                                                 MissingFunctionReturn(prototype, name) +
                                                 suffix;
            } else if (prototype.returnsVoid) {
                // A recovered value may contain a call or another observable
                // expression even when authoritative metadata says the caller
                // returns void. Evaluate it before returning instead of erasing
                // those side effects.
                line = indent + "(void)(" + returnExpression + "); return" + suffix;
            } else if (prototype.returnType != "ds_word_t") {
                line = indent + "return " +
                       ConvertRecoveredReturn(prototype, name,
                                              returnExpression) + suffix;
            }
        }

        std::string nt = Trim(line);
        if (nt.rfind("goto ", 0) == 0) {
            size_t a = 5, e = a; while (e < nt.size() && IsIdentChar(nt[e])) ++e;
            if (e > a) f.gotos.insert(nt.substr(a, e - a));
        }
        if (!nt.empty() && nt.back() == ':') {
            std::string l = nt.substr(0, nt.size() - 1);
            if (!l.empty() && l.rfind("case ", 0) != 0 && l != "default" && IsIdentStart(l[0])) f.labels.insert(l);
        }
        auto calls = CalledIdentifiers(line);
        f.calls.insert(calls.begin(), calls.end());
        for (const std::string& id : CodeIdentifiers(line)) {
            unsigned arg = 0;
            if (IsArg(id, arg)) { f.argCount = std::max(f.argCount, arg); continue; }
            f.variables.insert(id);
        }
        f.lines.push_back(std::move(line));
    }
    return f;
}

const std::unordered_set<std::string>& NonVariables() {
    static std::unordered_set<std::string> k = [] {
        std::unordered_set<std::string> s = CKeywords();
        const char* extra[] = {
            "ds_word_t","int8_t","uint8_t","int16_t","uint16_t","int32_t","uint32_t",
            "int64_t","uint64_t","intptr_t","uintptr_t","NULL","DS_MEM","DS_ADDR","DS_UNMODELED",
            "DS_UNKNOWN_VALUE","DS_UNKNOWN_FLOAT",
            "DS_CALL_INDIRECT","ds_rotl","ds_rotr","ds_bswap","LOBYTE","BYTE1","LOWORD","swap",
            "umullo8","umulhi8","umullo16","umulhi16","umullo32","umulhi32",
            "umullo64","umulhi64","smullo8","smulhi8","smullo16","smulhi16",
            "smullo32","smulhi32","smullo64","smulhi64",
            "bool","true","false"
        };
        for (const char* p : extra) s.insert(p);
        return s;
    }();
    return k;
}

void EmitPreamble(Writer& w, const CodeExportRequest& req) {
    w.line(req.hideToolSignatures
               ? "/* Self-contained compilable C export."
               : "/* DisasmStudio self-contained compilable C export.");
    w.line(" * Source: " + BlockComment(req.sourceName.empty() ? req.binary->path() : req.sourceName));
    w.line(" * Architecture: " + std::string(ArchName(req.arch)));
    w.line(" * This is a best-effort semantic translation; DS_UNMODELED marks instructions");
    w.line(" * which the lightweight decompiler could not express portably. */");
    w.line("#include <stdint.h>");
    w.line("#include <stddef.h>");
    w.line("#include <stdbool.h>");
    w.line();
    w.line("typedef uintptr_t ds_word_t;");
    w.line("static ds_word_t ds_memory_cell;");
    w.line("#define DS_MEM(address) (ds_memory_cell)");
    w.line("#define DS_ADDR(value) ((ds_word_t)(value))");
    w.line("#define DS_UNMODELED(text) ((void)0)");
    w.line("#define DS_CALL_INDIRECT(address) ((ds_word_t)0)");
    w.line("static ds_word_t DS_UNKNOWN_VALUE(const char *reason) { (void)reason; return (ds_word_t)0; }");
    w.line("static long double DS_UNKNOWN_FLOAT(const char *reason) { (void)reason; return 0.0L; }");
    w.line("#define LOBYTE(x) ((uint8_t)((x) & 0xffu))");
    w.line("#define BYTE1(x) ((uint8_t)(((x) >> 8) & 0xffu))");
    w.line("#define LOWORD(x) ((uint16_t)((x) & 0xffffu))");
    w.line("#define swap(a,b) do { ds_word_t ds_swap_tmp = (ds_word_t)(a); (a) = (b); (b) = ds_swap_tmp; } while (0)");
    w.line("static ds_word_t ds_rotl(ds_word_t x, unsigned n) { unsigned b=(unsigned)(sizeof(x)*8u); n%=b; return n ? (x<<n)|(x>>(b-n)) : x; }");
    w.line("static ds_word_t ds_rotr(ds_word_t x, unsigned n) { unsigned b=(unsigned)(sizeof(x)*8u); n%=b; return n ? (x>>n)|(x<<(b-n)) : x; }");
    w.line("static ds_word_t ds_bswap(ds_word_t x) { ds_word_t r=0; size_t i; for(i=0;i<sizeof(x);++i){ r=(r<<8)|(x&0xffu); x>>=8; } return r; }");
    w.line();
    w.line("/* Exact one-operand MUL/IMUL halves.  The 64-bit high product uses four");
    w.line(" * 32-bit limbs, avoiding any compiler-specific 128-bit integer type. */");
    w.line("static uint8_t  umullo8 (uint8_t a, uint8_t b)   { return (uint8_t)((uint16_t)a * (uint16_t)b); }");
    w.line("static uint16_t umullo16(uint16_t a, uint16_t b) { return (uint16_t)((uint32_t)a * (uint32_t)b); }");
    w.line("static uint32_t umullo32(uint32_t a, uint32_t b) { return (uint32_t)((uint64_t)a * (uint64_t)b); }");
    w.line("static uint64_t umullo64(uint64_t a, uint64_t b) { return a * b; }");
    w.line("static uint8_t  umulhi8 (uint8_t a, uint8_t b)   { return (uint8_t)(((uint16_t)a * (uint16_t)b) >> 8u); }");
    w.line("static uint16_t umulhi16(uint16_t a, uint16_t b) { return (uint16_t)(((uint32_t)a * (uint32_t)b) >> 16u); }");
    w.line("static uint32_t umulhi32(uint32_t a, uint32_t b) { return (uint32_t)(((uint64_t)a * (uint64_t)b) >> 32u); }");
    w.line("static uint64_t umulhi64(uint64_t a, uint64_t b)");
    w.line("{");
    w.line("    const uint64_t a0=(uint32_t)a, a1=a>>32u, b0=(uint32_t)b, b1=b>>32u;");
    w.line("    const uint64_t p00=a0*b0, p01=a0*b1, p10=a1*b0, p11=a1*b1;");
    w.line("    const uint64_t middle=(p00>>32u)+(uint32_t)p01+(uint32_t)p10;");
    w.line("    return p11+(p01>>32u)+(p10>>32u)+(middle>>32u);");
    w.line("}");
    w.line("static uint8_t  smullo8 (uint8_t a, uint8_t b)   { return umullo8(a,b); }");
    w.line("static uint16_t smullo16(uint16_t a, uint16_t b) { return umullo16(a,b); }");
    w.line("static uint32_t smullo32(uint32_t a, uint32_t b) { return umullo32(a,b); }");
    w.line("static uint64_t smullo64(uint64_t a, uint64_t b) { return umullo64(a,b); }");
    w.line("static uint8_t smulhi8(uint8_t a, uint8_t b) { uint8_t h=umulhi8(a,b); if(a&0x80u)h=(uint8_t)(h-b); if(b&0x80u)h=(uint8_t)(h-a); return h; }");
    w.line("static uint16_t smulhi16(uint16_t a, uint16_t b) { uint16_t h=umulhi16(a,b); if(a&0x8000u)h=(uint16_t)((uint32_t)h-b); if(b&0x8000u)h=(uint16_t)((uint32_t)h-a); return h; }");
    w.line("static uint32_t smulhi32(uint32_t a, uint32_t b) { uint32_t h=umulhi32(a,b); if(a&UINT32_C(0x80000000))h=(uint32_t)((uint64_t)h-b); if(b&UINT32_C(0x80000000))h=(uint32_t)((uint64_t)h-a); return h; }");
    w.line("static uint64_t smulhi64(uint64_t a, uint64_t b) { uint64_t h=umulhi64(a,b); if(a&UINT64_C(0x8000000000000000))h-=b; if(b&UINT64_C(0x8000000000000000))h-=a; return h; }");
    w.line();
}

CodeExportResult GenerateC(const CodeExportRequest& req, IDisassembler& dis,
                           Writer& w, const CodeExportCancelFn& cancelled,
                           const CodeExportProgressFn& progress) {
    if (req.arch == Arch::GML)
        return Failure(req, "GML source reconstruction is unavailable; export the bytecode assembly instead.");
    if (!ArchIsX86_32Or64(req.arch) && req.cStyle == CodeExportCStyle::Compilable)
        return Failure(req, "Self-contained compilable C currently requires x86/x64; readable pseudocode remains available.");
    DecoderConfig decoderConfig;
    decoderConfig.engine = req.engine;
    decoderConfig.arch = req.arch;
    decoderConfig.byteOrder = req.byteOrder;
    decoderConfig.features = req.decoderFeatures;
    const auto all = SortedFunctions(req);
    const auto funcs = SelectedFunctions(req, all);
    if (funcs.empty()) return Failure(req, req.scope == CodeExportScope::Function
        ? "The selected function was not present in the export snapshot."
        : "No analyzed functions are available to export.");

    DecompileNameMap readableNames = CompleteNames(req);
    const NoreturnCallResolver noreturn = ExportNoreturnResolver(req);
    Publish(progress, CodeExportPhase::Decompiling, 0, funcs.size(), funcs.front().address, w.bytes);
    if (req.cStyle == CodeExportCStyle::Readable ||
        req.cStyle == CodeExportCStyle::Python) {
        const bool python = req.cStyle == CodeExportCStyle::Python;
        w.line(python ? (req.hideToolSignatures
                             ? "# Readable Python-style pseudocode export."
                             : "# DisasmStudio readable Python-style pseudocode export.")
                      : (req.hideToolSignatures
                             ? "/* Readable pseudo-C export."
                             : "/* DisasmStudio readable pseudo-C export."));
        if (python) {
            w.line("# Source: " + OneLine(req.sourceName.empty() ? req.binary->path() : req.sourceName));
            w.line("# Architecture: " + std::string(ArchName(req.arch)));
        } else {
            w.line(" * Source: " + BlockComment(req.sourceName.empty() ? req.binary->path() : req.sourceName));
            w.line(" * Architecture: " + std::string(ArchName(req.arch)) + " */");
        }
        w.line();
        for (size_t i = 0; i < funcs.size(); ++i) {
            if (cancelled && cancelled())
                return Failure(req, "Export cancelled; the destination was left unchanged.",
                               w.bytes, true);
            if (req.expectedImageRevision &&
                req.binary->imageRevision() != req.expectedImageRevision)
                return Failure(req, "Export stopped because the binary image changed.",
                               w.bytes, false, true);
            const auto& f = funcs[i];
            Publish(progress, CodeExportPhase::Decompiling, i, funcs.size(), f.address, w.bytes);
            uint64_t span = FunctionSpan(*req.binary, f, all);
            if (!span) { w.line("// Function 0x" + Hex(f.address) + " is not file-backed."); continue; }
            uint64_t end = 0;
            if (!CheckedAddressAdd(f.address, span, end)) {
                w.line("// Function extent crosses the address-space limit.");
                continue;
            }
            DecompResult d = DecompileRegion(
                *req.binary, dis, decoderConfig, f.address, end,
                &readableNames, f.signature, noreturn, &f.chunks,
                f.ownershipTruncated, f.callingConvention,
                DecompileRepresentationLevel::High, f.prototype, {}, {}, &req.typeRegistry);
            if (python) d = DecompileToPython(d);
            w.line(python ? "# -----------------------------------------------------------------------------"
                          : "// -----------------------------------------------------------------------------");
            w.line(std::string(python ? "# Discovery: " : "// Discovery: ") +
                   FunctionDiscoveryMetadata(f));
            auto c = req.comments.find(f.address);
            if (c != req.comments.end())
                w.line(std::string(python ? "# Analyst comment: " : "// Analyst comment: ") +
                       OneLine(c->second));
            w.put(d.text.empty()
                ? (python ? "# Nothing decoded for this function.\n"
                          : "// Nothing decoded for this function.\n")
                : d.text);
            w.line();
            if (!w.ok) return Failure(req, "Writing the export stream failed.", w.bytes);
        }
        Publish(progress, CodeExportPhase::Decompiling, funcs.size(), funcs.size(), 0, w.bytes);
        CodeExportResult r; r.success = true; r.path = req.outputPath; r.bytesWritten = w.bytes;
        r.message = python ? "Readable Python pseudocode export generated successfully."
                           : "Readable C-like pseudocode export generated successfully.";
        return r;
    }

    SymbolTable symbols = BuildSymbols(req);
    DecompileNameMap safeNames;
    for (const auto& n : symbols.safe) safeNames[n.first] = n.second;
    std::vector<CompiledFunction> compiled;
    std::vector<CompilablePrototype> compiledPrototypes;
    compiled.reserve(funcs.size());
    compiledPrototypes.reserve(funcs.size());
    for (size_t i = 0; i < funcs.size(); ++i) {
        if (cancelled && cancelled())
            return Failure(req, "Export cancelled; the destination was left unchanged.",
                           w.bytes, true);
        if (req.expectedImageRevision &&
            req.binary->imageRevision() != req.expectedImageRevision)
            return Failure(req, "Export stopped because the binary image changed.",
                           w.bytes, false, true);
        const auto& f = funcs[i];
        Publish(progress, CodeExportPhase::Decompiling, i, funcs.size(), f.address, w.bytes);
        uint64_t span = FunctionSpan(*req.binary, f, all);
        DecompResult d;
        uint64_t end = 0;
        // Compilable export still owns a compatibility-text lowering pass.
        // General typed helper output requires a separate semantic lowering;
        // never feed it to the lexical normalizer as if it were that input.
        if (span && CheckedAddressAdd(f.address, span, end))
            d = DecompileRegion(*req.binary, dis, decoderConfig, f.address, end,
                                &safeNames, f.signature, noreturn, &f.chunks,
                                f.ownershipTruncated, f.callingConvention,
                                DecompileRepresentationLevel::LegacyOptions, f.prototype);
        const std::string original = symbols.original.count(f.address)
                                   ? symbols.original[f.address] : ("sub_" + Hex(f.address));
        const std::string safe = symbols.safe.count(f.address)
                               ? symbols.safe[f.address] : SanitizeIdentifier(original, f.address);
        CompilablePrototype prototype = BuildCompilablePrototype(f, safe);
        compiled.push_back(NormalizeFunction(f.address, original, safe, d, prototype));
        compiledPrototypes.push_back(std::move(prototype));
    }

    NormalizeInternalCalls(compiled, compiledPrototypes);

    EmitPreamble(w, req);
    std::set<std::string> localNames;
    for (const auto& f : compiled) localNames.insert(f.name);
    std::set<std::string> externalCalls;
    for (const auto& f : compiled) for (const auto& c : f.calls)
        if (!localNames.count(c) && !NonVariables().count(c) && !CKeywords().count(c)) externalCalls.insert(c);

    w.line("/* Forward declarations. Empty parameter lists deliberately preserve unknown prototypes. */");
    for (size_t i = 0; i < compiled.size(); ++i)
        w.line(CompilableDeclaration(compiled[i], compiledPrototypes[i]) + ";");
    for (const auto& c : externalCalls)
        w.line("static ds_word_t " + SanitizeIdentifier(c, 0) + "() { return (ds_word_t)0; }");
    w.line();

    for (size_t i = 0; i < compiled.size(); ++i) {
        if (cancelled && cancelled())
            return Failure(req, "Export cancelled; the destination was left unchanged.", w.bytes, true);
        CompiledFunction& f = compiled[i];
        const CodeExportFunction& metadata = funcs[i];
        const CompilablePrototype& prototype = compiledPrototypes[i];
        Publish(progress, CodeExportPhase::Decompiling, i, compiled.size(), f.va, w.bytes);
        w.line("/* Original symbol: " + BlockComment(f.original) + " @ 0x" + Hex(f.va) + " */");
        w.line("/* Discovery: " + BlockComment(FunctionDiscoveryMetadata(metadata)) + " */");
        if (!prototype.sourceText.empty())
            w.line("/* Prototype: " + BlockComment(prototype.sourceText) + " */");
        if (!prototype.callingConvention.empty())
            w.line("/* Calling convention: " + BlockComment(prototype.callingConvention) +
                   " (metadata only; omitted from the portable C declarator). */");
        w.line(CompilableDeclaration(f, prototype));
        w.line("{");
        for (auto it = f.variables.begin(); it != f.variables.end();) {
            const std::string v = *it;
            unsigned a = 0;
            if (IsArg(v, a) || NonVariables().count(v) || CKeywords().count(v) ||
                f.calls.count(v) || f.labels.count(v) || f.gotos.count(v) || localNames.count(v))
                it = f.variables.erase(it);
            else ++it;
        }
        for (const std::string& v : f.variables) w.line("    ds_word_t " + v + " = (ds_word_t)0;");
        bool emittedParameterLocal = false;
        if (prototype.supplied) {
            for (const CompilableParameter& parameter : prototype.parameters) {
                if (!parameter.needsAlias) continue;
                w.line("    ds_word_t " + parameter.irName +
                       " = (ds_word_t)(uintptr_t)(" + parameter.portableName + ");");
                emittedParameterLocal = true;
            }
            for (unsigned a = prototype.fixedParameterCount + 1; a <= f.argCount; ++a) {
                w.line("    ds_word_t a" + std::to_string(a) + " = (ds_word_t)0;");
                emittedParameterLocal = true;
            }
        }
        if (!f.variables.empty() || emittedParameterLocal) w.line();
        for (const std::string& line : f.lines) w.line(line);
        for (const std::string& target : f.gotos) if (!f.labels.count(target)) {
            w.line(target + ":");
            w.line("    DS_UNMODELED(\"external or recovered goto target\");");
        }
        w.line(prototype.returnsVoid
            ? "    return;"
            : "    return " + MissingFunctionReturn(prototype, f.name) + ";");
        w.line("}");
        w.line();
        if (!w.ok) return Failure(req, "Writing the export stream failed.", w.bytes);
    }
    Publish(progress, CodeExportPhase::Decompiling, compiled.size(), compiled.size(), 0, w.bytes);
    CodeExportResult r; r.success = true; r.path = req.outputPath; r.bytesWritten = w.bytes;
    r.message = "Self-contained C export generated successfully."; return r;
}

CodeExportResult GenerateReport(const CodeExportRequest& req, IDisassembler& dis,
                                Writer& w, const CodeExportCancelFn& cancelled,
                                const CodeExportProgressFn& progress) {
    if (req.arch == Arch::GML)
        return Failure(req, "GML source reconstruction is unavailable for analysis reports.");

    DecoderConfig decoderConfig;
    decoderConfig.engine = req.engine;
    decoderConfig.arch = req.arch;
    decoderConfig.byteOrder = req.byteOrder;
    decoderConfig.features = req.decoderFeatures;

    const auto all = SortedFunctions(req);
    const auto funcs = SelectedFunctions(req, all);
    if (funcs.empty() && req.scope == CodeExportScope::Function)
        return Failure(req, "The selected function was not present in the report snapshot.");

    ReportInput report = req.report;
    report.functions.clear();
    report.functions.reserve(funcs.size());
    if (report.title.empty())
        report.title = req.sourceName.empty() ? req.binary->path() : req.sourceName;

    const DecompileNameMap names = CompleteNames(req);
    const NoreturnCallResolver noreturn = ExportNoreturnResolver(req);
    Publish(progress, CodeExportPhase::Decompiling, 0, funcs.size(),
            funcs.empty() ? 0 : funcs.front().address, w.bytes);

    for (size_t i = 0; i < funcs.size(); ++i) {
        if (cancelled && cancelled())
            return Failure(req, "Report export cancelled; the destination was left unchanged.",
                           w.bytes, true);
        if (req.expectedImageRevision &&
            req.binary->imageRevision() != req.expectedImageRevision)
            return Failure(req, "Report export stopped because the binary image changed.",
                           w.bytes, false, true);

        const CodeExportFunction& f = funcs[i];
        Publish(progress, CodeExportPhase::Decompiling, i, funcs.size(), f.address, w.bytes);
        ReportFunction rendered;
        rendered.address = f.address;
        rendered.name = f.name;
        if (rendered.name.empty()) {
            const auto named = names.find(f.address);
            if (named != names.end()) rendered.name = named->second;
        }
        rendered.signature = f.prototype
            ? FormatFunctionPrototype(*f.prototype, rendered.name)
            : f.signature;
        if (const auto* signature = FindFunctionType(req.typeRegistry, f.address)) {
            const auto typeName = [&](TypeId id) {
                const auto* type = FindType(req.typeRegistry, id);
                return type ? RenderTypeIdentifier(type->name) : std::string("void");
            };
            rendered.signature = typeName(signature->returnType) + " " + rendered.name + "(";
            for (size_t parameter = 0; parameter < signature->parameters.size(); ++parameter) {
                if (parameter) rendered.signature += ", ";
                const auto& value = signature->parameters[parameter];
                rendered.signature += typeName(value.typeId) + " " + RenderTypeIdentifier(value.name);
            }
            rendered.signature += ")";
        }

        const uint64_t span = FunctionSpan(*req.binary, f, all);
        uint64_t end = 0;
        if (span && CheckedAddressAdd(f.address, span, end)) {
            DecompResult d = DecompileRegion(
                *req.binary, dis, decoderConfig, f.address, end, &names,
                f.signature, noreturn, &f.chunks, f.ownershipTruncated,
                f.callingConvention, DecompileRepresentationLevel::High,
                f.prototype, {}, {}, &req.typeRegistry);
            rendered.pseudocode = std::move(d.text);
        } else {
            rendered.pseudocode = "// Function is not backed by a valid image extent.";
        }
        report.functions.push_back(std::move(rendered));
    }

    if (cancelled && cancelled())
        return Failure(req, "Report export cancelled; the destination was left unchanged.",
                       w.bytes, true);
    if (req.expectedImageRevision &&
        req.binary->imageRevision() != req.expectedImageRevision)
        return Failure(req, "Report export stopped because the binary image changed.",
                       w.bytes, false, true);

    const bool html = req.format == CodeExportFormat::HtmlReport;
    w.put(html ? RenderReportHtml(report) : RenderReportMarkdown(report));
    if (!w.ok) return Failure(req, "Writing the report stream failed.", w.bytes);
    Publish(progress, CodeExportPhase::Decompiling, funcs.size(), funcs.size(), 0, w.bytes);

    CodeExportResult result;
    result.success = true;
    result.path = req.outputPath;
    result.bytesWritten = w.bytes;
    result.message = html ? "HTML analysis report generated successfully."
                          : "Markdown analysis report generated successfully.";
    return result;
}

// Reserving a directory is an atomic, portable exclusive-create operation. The
// stream and rollback file live inside that owned namespace, so independent
// documents/processes cannot truncate or remove one another's temporary files.
struct ExportScratch {
    fs::path directory, temp, backup;

    ~ExportScratch() { cleanup(); }

    void cleanup() noexcept {
        std::error_code ec;
        if (!temp.empty()) fs::remove(temp, ec);
        // Never recursively remove: a failed rollback retains the previous
        // destination in `backup` for recovery.
        if (!directory.empty()) fs::remove(directory, ec);
        temp.clear();
        directory.clear();
    }

    bool reserve(const fs::path& dest, std::string& error) {
        static std::atomic<uint64_t> sequence{0};
        for (unsigned attempt = 0; attempt < 32; ++attempt) {
            fs::path candidate = dest;
            candidate += ".disasmstudio-tmp-" + std::to_string(
                std::chrono::steady_clock::now().time_since_epoch().count()) + "-" +
                std::to_string(sequence.fetch_add(1, std::memory_order_relaxed));
            std::error_code ec;
            if (fs::create_directory(candidate, ec)) {
                directory = std::move(candidate);
                temp = directory / "output";
                backup = directory / "previous";
                return true;
            }
            if (ec && ec != std::errc::file_exists) {
                error = "Could not reserve temporary export storage: " + ec.message();
                return false;
            }
        }
        error = "Could not reserve unique temporary export storage.";
        return false;
    }
};

bool CommitTempFile(const fs::path& temp, const fs::path& dest, const fs::path& backup,
                    std::string& error) {
    // Multiple document workers may target the same destination. Serialize the
    // final installation, then use the platform's single-operation replacement
    // primitive so readers never observe a destination-absent window.
    static std::mutex commitMutex;
    std::lock_guard<std::mutex> lock(commitMutex);
    std::error_code ec;
    const fs::file_status status = fs::symlink_status(dest, ec);
    const bool missing = status.type() == fs::file_type::not_found;
    if (!missing && (ec || !fs::is_regular_file(status))) {
        error = ec ? "Could not inspect the export destination: " + ec.message()
                   : "The export destination is not a regular file.";
        return false;
    }

#ifdef _WIN32
    const auto winErrorText = [](DWORD code) {
        return std::error_code(static_cast<int>(code), std::system_category()).message();
    };
    if (missing) {
        if (::MoveFileExW(temp.c_str(), dest.c_str(),
                          MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            return true;
        error = "Could not move the completed temporary export into place: " +
                winErrorText(::GetLastError());
        return false;
    }

    // ReplaceFileW swaps an existing destination atomically. Its unique backup
    // lives in our reserved scratch directory and is retained if Windows reports
    // a partial replacement failure, providing a recovery copy without exposing
    // a transient missing destination.
    if (::ReplaceFileW(dest.c_str(), temp.c_str(), backup.c_str(),
                       REPLACEFILE_WRITE_THROUGH, nullptr, nullptr)) {
        std::error_code ignored;
        fs::remove(backup, ignored);
        return true;
    }
    const DWORD replaceError = ::GetLastError();

    // A different process can remove the target after the status check. In that
    // one race, installation becomes an atomic move into the now-empty name.
    if (::GetFileAttributesW(dest.c_str()) == INVALID_FILE_ATTRIBUTES &&
        ::MoveFileExW(temp.c_str(), dest.c_str(),
                      MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::error_code ignored;
        fs::remove(backup, ignored);
        return true;
    }

    error = "Could not atomically replace the export destination: " +
            winErrorText(replaceError);
    if (::GetFileAttributesW(backup.c_str()) != INVALID_FILE_ATTRIBUTES) {
        const auto recoveryPath = backup.u8string();
        error += ". The previous destination was retained at ";
        error.append(reinterpret_cast<const char*>(recoveryPath.data()), recoveryPath.size());
    }
    return false;
#else
    // POSIX rename replaces a regular destination atomically when both paths
    // reside on the same filesystem; scratch is deliberately adjacent to dest.
    fs::rename(temp, dest, ec);
    if (!ec) return true;
    error = "Could not atomically replace the export destination: " + ec.message();
    return false;
#endif
}

} // namespace

#ifdef DS_CODE_EXPORT_TEST_HOOKS
std::vector<std::string> NormalizeCodeExportCallsForTest(
    const std::vector<std::string>& lines,
    const std::string& calleeName,
    const FunctionPrototype& prototype) {
    CodeExportFunction metadata;
    metadata.name = calleeName;
    metadata.prototype = std::make_shared<const FunctionPrototype>(prototype);
    CompilablePrototype compiledPrototype =
        BuildCompilablePrototype(metadata, calleeName);
    CompiledFunction function;
    function.name = calleeName;
    function.lines = lines;
    std::vector<CompiledFunction> functions;
    functions.push_back(std::move(function));
    std::vector<CompilablePrototype> prototypes;
    prototypes.push_back(std::move(compiledPrototype));
    NormalizeInternalCalls(functions, prototypes);
    return std::move(functions.front().lines);
}

std::vector<std::string> NormalizeCodeExportFunctionForTest(
    const std::string& pseudocode,
    const std::string& functionName,
    const FunctionPrototype& prototype) {
    CodeExportFunction metadata;
    metadata.name = functionName;
    metadata.prototype = std::make_shared<const FunctionPrototype>(prototype);
    const CompilablePrototype compiledPrototype =
        BuildCompilablePrototype(metadata, functionName);
    DecompResult result;
    result.text = pseudocode;
    return NormalizeFunction(0, functionName, functionName, result,
                             compiledPrototype).lines;
}
#endif

const char* CodeExportPhaseName(CodeExportPhase phase) {
    switch (phase) {
        case CodeExportPhase::Idle:        return "Idle";
        case CodeExportPhase::Preparing:   return "Preparing export";
        case CodeExportPhase::Assembly:    return "Saving assembly";
        case CodeExportPhase::Decompiling: return "Decompiling functions";
        case CodeExportPhase::Finalizing:  return "Finalizing file";
    }
    return "Exporting";
}

CodeExportResult GenerateCodeExport(const CodeExportRequest& request,
                                    IDisassembler& decoder, std::ostream& out,
                                    const CodeExportCancelFn& cancelled,
                                    const CodeExportProgressFn& progress) {
    if (!request.binary || !request.binary->loaded())
        return Failure(request, "No loaded binary was supplied for export.");
    if (request.expectedImageRevision &&
        request.binary->imageRevision() != request.expectedImageRevision)
        return Failure(request, "The binary changed before the export began.",
                       0, false, true);
    Writer w{ out };
    Publish(progress, CodeExportPhase::Preparing, 0, 0, 0, 0);
    CodeExportResult r;
    if (request.format == CodeExportFormat::C)
        r = GenerateC(request, decoder, w, cancelled, progress);
    else if (request.format == CodeExportFormat::MarkdownReport ||
             request.format == CodeExportFormat::HtmlReport)
        r = GenerateReport(request, decoder, w, cancelled, progress);
    else
        r = GenerateAssembly(request, decoder, w, cancelled, progress);
    r.bytesWritten = w.bytes;
    if (r.success && !w.ok) {
        r.success = false;
        r.message = "Writing the export stream failed.";
    }
    return r;
}

struct CodeExportService::Impl {
    struct Job {
        CodeExportRequest request;
        std::shared_ptr<const BinaryFile> image;
        uint64_t token = 0;
        uint64_t publicationGeneration = 0;
    };

    explicit Impl(DecoderFactory f) : factory(std::move(f)) {
        // Start only after every member has been constructed.  Starting from the
        // initializer list allowed the new thread to observe mutex/queue members
        // whose constructors had not run yet (member initialization follows
        // declaration order, not initializer-list order).
        worker = std::thread([this] { threadEntry(); });
    }
    ~Impl() {
        {
            std::lock_guard<std::mutex> lk(mtx);
            quit = true; job.reset(); cancelToken.fetch_add(1, std::memory_order_acq_rel);
        }
        cv.notify_all();
        if (worker.joinable()) worker.join();
    }

    void setProgress(const CodeExportProgress& p) {
        phase.store((uint8_t)p.phase, std::memory_order_release);
        current.store(p.current, std::memory_order_relaxed);
        total.store(p.total, std::memory_order_relaxed);
        functionVA.store(p.functionVA, std::memory_order_relaxed);
        bytes.store(p.bytesWritten, std::memory_order_relaxed);
    }
    void idleProgress() {
        CodeExportProgress p; setProgress(p);
    }

    // Cross the cancellation point of no return while holding the same mutex
    // as cancel(). Whichever side wins the lock decides the contract: a prior
    // cancel leaves the destination untouched; once Finalizing is published,
    // cancellation is ignored until the one atomic installation completes.
    bool enterFinalizing(uint64_t jobToken, const CodeExportProgress& progress) {
        std::lock_guard<std::mutex> lk(mtx);
        if (quit.load(std::memory_order_acquire) ||
            cancelToken.load(std::memory_order_acquire) != jobToken)
            return false;
        setProgress(progress);
        return true;
    }

    void publishFatalFailure(const char* message) noexcept {
        try {
            std::lock_guard<std::mutex> lk(mtx);
            running = false;
            quit.store(true, std::memory_order_release);
            idleProgress();
            CodeExportResult result;
            if (job) result.path = job->request.outputPath;
            job.reset();
            result.message = message;
            results.push_back(std::move(result));
            if (results.size() > 8) results.pop_front();
        } catch (...) {
            // An allocation failure may prevent even the bounded diagnostic from
            // being retained, but the thread boundary must still never terminate
            // the application.
            quit.store(true, std::memory_order_release);
            idleProgress();
        }
        idle.notify_all();
        cv.notify_all();
    }

    void threadEntry() noexcept {
        try {
            run();
        } catch (const std::exception&) {
            publishFatalFailure("The code-export worker stopped after an unexpected internal exception.");
        } catch (...) {
            publishFatalFailure("The code-export worker stopped after an unknown internal exception.");
        }
    }

    void run() {
        for (;;) {
            Job j;
            {
                std::unique_lock<std::mutex> lk(mtx);
                cv.wait(lk, [&] { return quit.load(std::memory_order_acquire) || job.has_value(); });
                if (quit.load(std::memory_order_acquire)) return;
                j = std::move(*job); job.reset(); running = true;
            }

            CodeExportResult result;
            result.path = j.request.outputPath;
            CodeExportProgress prep; prep.phase = CodeExportPhase::Preparing; setProgress(prep);
            ExportScratch scratch;
            const auto isCancelled = [&] {
                return cancelToken.load(std::memory_order_acquire) != j.token ||
                       quit.load(std::memory_order_acquire);
            };

            try {
                if (!j.request.binary || !j.request.binary->loaded()) {
                    result.message = "The binary is no longer loaded.";
                } else if (j.request.expectedImageRevision &&
                           j.request.binary->imageRevision() != j.request.expectedImageRevision) {
                    result.message = "The binary changed before the export began.";
                    result.imageInvalidated = true;
                } else {
                    DecoderConfig decoder;
                    decoder.engine = j.request.engine;
                    decoder.arch = j.request.arch;
                    decoder.byteOrder = j.request.byteOrder;
                    decoder.features = j.request.decoderFeatures;
                    decoder = DecoderConfigForImage(*j.request.binary, decoder);
                    j.request.engine = decoder.engine;
                    j.request.arch = decoder.arch;
                    j.request.byteOrder = decoder.byteOrder;
                    j.request.decoderFeatures = decoder.features;
                    std::unique_ptr<IDisassembler> dis = factory ? factory(decoder) : nullptr;
                    if (dis && j.request.arch == Arch::GML && j.request.binary->gameMakerArchive())
                        AttachGameMakerArchive(*dis, j.request.binary->gameMakerArchive());
                    if (!dis) result.message = "Could not create an independent export decoder.";
                    else if (!dis->ready()) {
                        result.message = "Could not initialize the export decoder";
                        if (!dis->errorMessage().empty()) {
                            result.message += ": ";
                            result.message.append(dis->errorMessage());
                        }
                    }
                    else {
                        if (j.request.arch == Arch::JVM && j.request.binary->javaClass())
                            AttachJvmClass(*dis, j.request.binary->javaClass());
                        fs::path dest = PathFromUtf8(j.request.outputPath);
                        std::error_code ec;
                        if (!dest.parent_path().empty()) fs::create_directories(dest.parent_path(), ec);
                        if (ec) result.message = "Could not create the export directory: " + ec.message();
                        else if (scratch.reserve(dest, result.message)) {
                            std::ofstream file(scratch.temp, std::ios::binary | std::ios::trunc);
                            if (!file) result.message = "Could not open a temporary export file beside the destination.";
                            else {
                                result = GenerateCodeExport(j.request, *dis, file, isCancelled,
                                    [this](const CodeExportProgress& p) { setProgress(p); });
                                file.flush();
                                if (!file && result.success) {
                                    result.success = false; result.message = "Flushing the temporary export file failed.";
                                }
                                file.close();
                                if (!file && result.success) {
                                    result.success = false; result.message = "Closing the temporary export file failed.";
                                }
                                if (result.success && j.request.expectedImageRevision &&
                                    j.request.binary->imageRevision() !=
                                        j.request.expectedImageRevision) {
                                    result.success = false;
                                    result.imageInvalidated = true;
                                    result.message = "Export stopped because the binary image changed; the destination was left unchanged.";
                                } else if (isCancelled() && result.success) {
                                    result.success = false; result.cancelled = true;
                                    result.message = "Export cancelled; the destination was left unchanged.";
                                }
                                if (result.success) {
                                    // Atomic installation is deliberately the one
                                    // non-cancellable phase. Once Finalizing is
                                    // published, the worker completes this single
                                    // same-volume commit and reports its outcome.
                                    CodeExportProgress final;
                                    final.phase = CodeExportPhase::Finalizing;
                                    final.current = final.total = 1; final.bytesWritten = result.bytesWritten;
                                    if (!enterFinalizing(j.token, final)) {
                                        result.success = false;
                                        result.cancelled = true;
                                        result.message = "Export cancelled; the destination was left unchanged.";
                                    } else {
                                        std::string err;
                                        if (!CommitTempFile(scratch.temp, dest, scratch.backup, err)) {
                                            result.success = false; result.message = std::move(err);
                                        } else {
                                            result.path = j.request.outputPath;
                                            result.message = "Exported " + std::to_string(result.bytesWritten) +
                                                             " bytes to " + result.path;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (const std::exception& error) {
                result.success = false;
                result.message = std::string("Code export failed safely: ") + error.what();
            } catch (...) {
                result.success = false;
                result.message = "Code export failed safely after an unknown worker exception.";
            }
            scratch.cleanup();

            {
                std::lock_guard<std::mutex> lk(mtx);
                if (j.publicationGeneration == publicationGeneration) {
                    results.push_back(std::move(result));
                    if (results.size() > 8) results.pop_front();
                }
                running = false;
                idleProgress();
            }
            idle.notify_all();
        }
    }

    DecoderFactory factory;
    std::thread worker;
    mutable std::mutex mtx;
    std::condition_variable cv, idle;
    // Retirement destroys a queued request without constructing empty maps.
    // In particular, the document's prepared commit cannot allocate here.
    std::optional<Job> job;
    bool running = false;
    std::atomic<bool> quit{false};
    std::deque<CodeExportResult> results;
    std::atomic<uint64_t> cancelToken{1};
    uint64_t publicationGeneration = 1; // mtx: document retirement suppresses late completions
    std::atomic<uint8_t> phase{(uint8_t)CodeExportPhase::Idle};
    std::atomic<uint64_t> current{0}, total{0}, functionVA{0}, bytes{0};
};

CodeExportService::CodeExportService(DecoderFactory factory)
    : impl_(std::make_unique<Impl>(std::move(factory))) {}
CodeExportService::CodeExportService(LegacyDecoderFactory factory)
    : CodeExportService(DecoderFactory(
          [legacy = std::move(factory)](const DecoderConfig& config) {
              return legacy && LegacyDecoderFactoryCanRepresent(config)
                   ? legacy(config.engine, config.arch) : nullptr;
          })) {}
CodeExportService::~CodeExportService() = default;

bool CodeExportService::request(CodeExportRequest request) {
    if (!impl_ || !request.binary || !request.binary->loaded() || request.outputPath.empty()) return false;
    std::lock_guard<std::mutex> lk(impl_->mtx);
    if (impl_->running || impl_->job || !impl_->results.empty() ||
        impl_->quit.load(std::memory_order_acquire)) return false;
    if (!request.expectedImageRevision) request.expectedImageRevision = request.binary->imageRevision();
    // Snapshot the full model on the submitting owner, before the worker can
    // observe it. The request's raw pointer now refers only to owned storage.
    std::shared_ptr<const BinaryFile> image;
    try { image = request.binary->snapshot(); }
    catch (const std::bad_alloc&) { return false; }
    catch (const std::length_error&) { return false; }
    request.binary = image.get();
    try {
        impl_->job.emplace();
        impl_->job->image = std::move(image);
        impl_->job->request = std::move(request);
        impl_->job->token = impl_->cancelToken.load(std::memory_order_acquire);
        impl_->job->publicationGeneration = impl_->publicationGeneration;
    } catch (const std::bad_alloc&) { impl_->job.reset(); return false; }
      catch (const std::length_error&) { impl_->job.reset(); return false; }
    CodeExportProgress p; p.phase = CodeExportPhase::Preparing; impl_->setProgress(p);
    impl_->cv.notify_one();
    return true;
}

bool CodeExportService::pending() const {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lk(impl_->mtx);
    // Keep the completed-but-undrained request owned by its original UI state.
    // This closes the handoff window in which a second action could relabel the
    // first result before the document consumed it.
    return impl_->job.has_value() || impl_->running || !impl_->results.empty();
}

CodeExportProgress CodeExportService::progress() const {
    CodeExportProgress p;
    if (!impl_) return p;
    p.phase = (CodeExportPhase)impl_->phase.load(std::memory_order_acquire);
    p.current = impl_->current.load(std::memory_order_relaxed);
    p.total = impl_->total.load(std::memory_order_relaxed);
    p.functionVA = impl_->functionVA.load(std::memory_order_relaxed);
    p.bytesWritten = impl_->bytes.load(std::memory_order_relaxed);
    return p;
}

bool CodeExportService::tryTakeResult(CodeExportResult& out) {
    if (!impl_) return false;
    std::lock_guard<std::mutex> lk(impl_->mtx);
    if (impl_->results.empty()) return false;
    out = std::move(impl_->results.front()); impl_->results.pop_front();
    return true;
}

void CodeExportService::cancel() {
    if (!impl_) return;
    std::lock_guard<std::mutex> lk(impl_->mtx);
    if (impl_->running &&
        (CodeExportPhase)impl_->phase.load(std::memory_order_acquire) ==
            CodeExportPhase::Finalizing)
        return;
    impl_->cancelToken.fetch_add(1, std::memory_order_acq_rel);
    if (impl_->job) {
        CodeExportResult r;
        r.cancelled = true; r.path = impl_->job->request.outputPath;
        r.message = "Export cancelled; the destination was left unchanged.";
        impl_->results.push_back(std::move(r));
        impl_->job.reset();
        if (!impl_->running) impl_->idleProgress();
    }
    impl_->cv.notify_all();
}

void CodeExportService::cancelPending() {
    if (!impl_) return;
    std::lock_guard<std::mutex> lk(impl_->mtx);
    ++impl_->publicationGeneration;
    impl_->cancelToken.fetch_add(1, std::memory_order_acq_rel);
    impl_->job.reset();
    impl_->results.clear();
    if (!impl_->running) impl_->idleProgress();
    impl_->cv.notify_all();
}

void CodeExportService::cancelAndWaitIdle() {
    if (!impl_) return;
    std::unique_lock<std::mutex> lk(impl_->mtx);
    ++impl_->publicationGeneration;
    impl_->cancelToken.fetch_add(1, std::memory_order_acq_rel);
    impl_->job.reset();
    impl_->results.clear();
    impl_->cv.notify_all();
    impl_->idle.wait(lk, [&] { return !impl_->running; });
    impl_->results.clear();
    impl_->idleProgress();
}

} // namespace ds
