#include "Core/CodeExport.h"
#include "Core/BinaryFile.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(x, msg) do { if (!(x)) { std::fprintf(stderr, "FAIL: %s\n", msg); ++g_fail; } } while (0)

class ExportStubDisasm : public IDisassembler {
public:
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "export-test-stub"; }

    std::vector<Instruction> disassemble(const uint8_t* p, size_t n, uint64_t va,
                                         size_t max = 0) override {
        std::vector<Instruction> out;
        for (size_t off = 0; off < n && (!max || out.size() < max);) {
            Instruction in;
            if (!decodeOne(p + off, n - off, va + off, in)) { ++off; continue; }
            out.push_back(in); off += in.length;
        }
        return out;
    }

    bool decodeOne(const uint8_t* p, size_t n, uint64_t va, Instruction& out) override {
        if (!p || !n || p[0] == 0xFF) return false;
        out = {};
        out.address = va; out.length = 1;
        char b[4]; std::snprintf(b, sizeof(b), "%02X", p[0]); out.bytes = b;
        switch (p[0]) {
            case 0x01: out.mnemonic = "mov"; out.operands = "rax, 0x2a"; break;
            case 0x02:
                out.mnemonic = "call"; out.isBranch = out.isCall = true;
                out.branchTarget = 0x2000; out.branchTargetValid = true; break;
            case 0x03: out.mnemonic = "ret"; out.isBranch = out.isRet = true; break;
            case 0x04: out.mnemonic = "cpuid"; break; // becomes DS_UNMODELED in compilable C
            case 0x05: out.mnemonic = "lea"; out.operands = "rax, [rax + 4]"; break;
            default:   out.mnemonic = "nop"; break;
        }
        return true;
    }
};

class GateExportDisasm final : public ExportStubDisasm {
public:
    GateExportDisasm(std::shared_ptr<std::atomic<bool>> entered,
                     std::shared_ptr<std::atomic<bool>> release)
        : entered_(std::move(entered)), release_(std::move(release)) {}

    bool decodeOne(const uint8_t* p, size_t n, uint64_t va, Instruction& out) override {
        bool expected = false;
        if (gated_.compare_exchange_strong(expected, true)) {
            entered_->store(true, std::memory_order_release);
            while (!release_->load(std::memory_order_acquire)) std::this_thread::yield();
        }
        return ExportStubDisasm::decodeOne(p, n, va, out);
    }

private:
    std::shared_ptr<std::atomic<bool>> entered_, release_;
    std::atomic<bool> gated_{false};
};

class TypedMemoryExportDisasm final : public ExportStubDisasm {
public:
    bool decodeOne(const uint8_t* p, size_t n, uint64_t va, Instruction& out) override {
        if (!p || !n) return false;
        auto reg = [](OperandAccess access) {
            TypedOperand operand;
            operand.kind = OperandKind::Register; operand.registerName = "eax";
            operand.widthBits = 32; operand.access = access;
            return operand;
        };
        auto memory = [](const char* base, OperandAccess access) {
            TypedOperand operand;
            operand.kind = OperandKind::Memory; operand.baseRegister = base;
            operand.widthBits = 32; operand.addressWidthBits = 64; operand.access = access;
            return operand;
        };
        out = {}; out.address = va;
        if (p[0] == 0x8B && n >= 2 && p[1] == 0x01) {
            out.length = 2; out.bytes = "8B 01"; out.mnemonic = "mov";
            out.operands = "eax, dword ptr [rcx]";
            out.typedOperands = {reg(OperandAccess::Write), memory("rcx", OperandAccess::Read)};
        } else if (p[0] == 0x83 && n >= 3 && p[1] == 0xC0 && p[2] == 0x64) {
            out.length = 3; out.bytes = "83 C0 64"; out.mnemonic = "add"; out.operands = "eax, 100";
            TypedOperand amount;
            amount.kind = OperandKind::Immediate; amount.immediate = 100;
            amount.widthBits = 32; amount.access = OperandAccess::Read;
            out.typedOperands = {reg(OperandAccess::ReadWrite), amount};
        } else if (p[0] == 0x89 && n >= 2 && p[1] == 0x02) {
            out.length = 2; out.bytes = "89 02"; out.mnemonic = "mov";
            out.operands = "dword ptr [rdx], eax";
            out.typedOperands = {memory("rdx", OperandAccess::Write), reg(OperandAccess::Read)};
        } else if (p[0] == 0xC3) {
            out.length = 1; out.bytes = "C3"; out.mnemonic = "ret";
            out.isRet = out.isBranch = true; out.flow.kind = FlowKind::Return;
            out.registersRead = {"rsp"}; out.registersWritten = {"rsp"};
        } else return false;
        return true;
    }
};

class FixedWidthExportDisasm final : public IDisassembler {
public:
    Engine engine() const override { return Engine::Capstone; }
    const char* engineName() const override { return "fixed-width-export-test"; }
    uint32_t invalidDecodeWidth() const override { return 4; }
    bool decodeOne(const uint8_t* p, size_t n, uint64_t va, Instruction& out) override {
        if (!p || n < 4 || p[0] == 0xFF) return false;
        out = {}; out.address = va; out.length = 4; out.mnemonic = "nop";
        char b[16];
        std::snprintf(b, sizeof(b), "%02X %02X %02X %02X", p[0], p[1], p[2], p[3]);
        out.bytes = b;
        return true;
    }
    std::vector<Instruction> disassemble(const uint8_t* p, size_t n, uint64_t va,
                                         size_t max = 0) override {
        std::vector<Instruction> out;
        for (size_t off = 0; off < n && (!max || out.size() < max);) {
            Instruction in;
            if (!decodeOne(p + off, n - off, va + off, in)) {
                off += std::min<size_t>(n - off, invalidDecodeWidth());
                continue;
            }
            out.push_back(in); off += in.length;
        }
        return out;
    }
};

class MultiplyExportDisasm final : public ExportStubDisasm {
public:
    const char* engineName() const override { return "multiply-export-test"; }

    bool decodeOne(const uint8_t* p, size_t n, uint64_t va, Instruction& out) override {
        if (!p || !n) return false;
        out = {};
        out.address = va; out.length = 1;
        char b[4]; std::snprintf(b, sizeof(b), "%02X", p[0]); out.bytes = b;
        switch (p[0]) {
            case 0x10: out.mnemonic = "mov"; out.operands = "rax, 3"; return true;
            case 0x11: out.mnemonic = "mov"; out.operands = "rcx, 4"; return true;
            case 0x12: out.mnemonic = "mul";  out.operands = "cl";  return true;
            case 0x13: out.mnemonic = "imul"; out.operands = "cl";  return true;
            case 0x14: out.mnemonic = "mul";  out.operands = "cx";  return true;
            case 0x15: out.mnemonic = "imul"; out.operands = "cx";  return true;
            case 0x16: out.mnemonic = "mul";  out.operands = "ecx"; return true;
            case 0x17: out.mnemonic = "imul"; out.operands = "ecx"; return true;
            case 0x18: out.mnemonic = "mul";  out.operands = "rcx"; return true;
            case 0x19: out.mnemonic = "imul"; out.operands = "rcx"; return true;
            default: return ExportStubDisasm::decodeOne(p, n, va, out);
        }
    }
};

class PrototypeCallExportDisasm final : public ExportStubDisasm {
public:
    const char* engineName() const override { return "prototype-call-export-test"; }

    bool decodeOne(const uint8_t* p, size_t n, uint64_t va, Instruction& out) override {
        if (!p || !n) return false;
        out = {};
        out.address = va; out.length = 1;
        char b[4]; std::snprintf(b, sizeof(b), "%02X", p[0]); out.bytes = b;
        switch (p[0]) {
            case 0x20:
                out.mnemonic = "call"; out.isBranch = out.isCall = true;
                out.branchTarget = 0x4000; out.branchTargetValid = true; return true;
            case 0x21:
                out.mnemonic = "call"; out.isBranch = out.isCall = true;
                out.branchTarget = 0x4002; out.branchTargetValid = true; return true;
            case 0x22: out.mnemonic = "mov"; out.operands = "rbx, rax"; return true;
            case 0x23: out.mnemonic = "add"; out.operands = "rax, rbx"; return true;
            case 0x24: out.mnemonic = "mov"; out.operands = "rcx, 1"; return true;
            case 0x25: out.mnemonic = "mov"; out.operands = "rdx, 2"; return true;
            case 0x26: out.mnemonic = "mov"; out.operands = "r8, 3"; return true;
            case 0x27: out.mnemonic = "mul"; out.operands = "rcx"; return true;
            case 0x28: out.mnemonic = "mov"; out.operands = "r8, rax"; return true;
            case 0x29:
                out.mnemonic = "call"; out.isBranch = out.isCall = true;
                out.branchTarget = 0x4013; out.branchTargetValid = true; return true;
            case 0x2A:
                out.mnemonic = "call"; out.isBranch = out.isCall = true;
                out.branchTarget = 0x4015; out.branchTargetValid = true; return true;
            case 0x2B:
                out.mnemonic = "opaque";
                out.operands = "\"__int32 _rotl( a*(b\", my__int32_symbol, "
                               "custom_bswap(x), '_rotr(' /* __int64 bswap(";
                return true;
            case 0x2C:
                out.mnemonic = "opaque";
                out.operands = "__int16 _rotr( &( */ // __int8 bswap(";
                return true;
            default: return ExportStubDisasm::decodeOne(p, n, va, out);
        }
    }
};

static std::string slurp(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream s; s << f.rdbuf(); return s.str();
}

static bool hasMacroAssignment(const std::string& text, const std::string& macro) {
    for (size_t at = text.find(macro + "("); at != std::string::npos;
         at = text.find(macro + "(", at + macro.size() + 1)) {
        const size_t close = text.find(')', at + macro.size() + 1);
        if (close == std::string::npos) return false;
        size_t next = close + 1;
        while (next < text.size() && (text[next] == ' ' || text[next] == '\t')) ++next;
        if (next < text.size() && text[next] == '=' &&
            (next + 1 >= text.size() || text[next + 1] != '='))
            return true;
    }
    return false;
}

static bool awaitExport(CodeExportService& service, CodeExportResult& result) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        if (service.tryTakeResult(result)) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return false;
}

int main() {
    namespace fs = std::filesystem;
    const std::string imagePath = "ds_code_export_fixture.bin";
    const std::string outPath = "ds_code_export_generated.c";
    const std::string cancelPath = "ds_code_export_cancelled.c";
    const std::string reportPath = "ds_code_export_report.md";
    const std::string reportCancelPath = "ds_code_export_report_cancelled.md";
    const std::string objPath = "ds_code_export_generated.obj";
    const std::string logPath = "ds_code_export_compile.log";
    const std::vector<uint8_t> bytes = {
        0x01, 0x02, 0x04, 0x03, // first function: value, external call, raw op, return
        0x05, 0x01, 0x03, 0xFF  // second function plus an ASM decode failure
    };
    { std::ofstream f(imagePath, std::ios::binary | std::ios::trunc);
      f.write((const char*)bytes.data(), (std::streamsize)bytes.size()); }

    BinaryFile bin;
    CHECK(bin.loadRaw(imagePath, 0x1000), "load raw export fixture");

    CodeExportRequest req;
    req.binary = &bin; req.engine = Engine::Zydis; req.arch = Arch::X64;
    req.sourceName = "fixture */ still-comment.c";
    req.expectedImageRevision = bin.imageRevision();
    req.functions = {
        { 0x1000, 4, "9bad.name", "__int64 (a1)" },
        { 0x1004, 4, "9bad-name", "__int64 ()" }
    };
    req.names[0x1000] = "9bad.name";
    req.names[0x1004] = "9bad-name"; // sanitizes to same base; VA suffix must de-dup
    req.names[0x2000] = "KERNEL32.Create-FileW";
    req.comments[0x1000] = "analyst entry comment";

    // Analysis reports are pure generator modes: immutable metadata is combined
    // with worker-style decompilation snapshots without consulting UI state.
    {
        ExportStubDisasm dis;
        CodeExportRequest report = req;
        report.format = CodeExportFormat::MarkdownReport;
        report.report.title = "Fixture report";
        report.report.hashHex = "a1b2c3";
        report.report.arch = "x64";
        report.report.engine = "test";
        report.report.functionCount = 2;
        report.report.stringCount = 7;
        report.report.notes = "immutable report metadata";
        report.report.bookmarks.push_back({0x1000, "entry"});
        std::ostringstream markdown;
        std::vector<CodeExportProgress> reportProgress;
        const CodeExportResult markdownResult =
            GenerateCodeExport(report, dis, markdown, {},
                [&](const CodeExportProgress& item) { reportProgress.push_back(item); });
        CHECK(markdownResult.success,
              "Markdown report generator succeeds without a file or UI dependency");
        CHECK(markdown.str().find("# Analysis report: Fixture report") != std::string::npos &&
              markdown.str().find("Decompiled functions (2)") != std::string::npos &&
              markdown.str().find("### 9bad.name") != std::string::npos &&
              markdown.str().find("immutable report metadata") != std::string::npos,
              "Markdown report contains immutable metadata and decompiled named functions");
        CHECK(std::any_of(reportProgress.begin(), reportProgress.end(), [](const auto& item) {
                  return item.phase == CodeExportPhase::Decompiling &&
                         item.current == 1 && item.total == 2 && item.functionVA == 0x1004;
              }), "report generator publishes per-function progress");

        report.format = CodeExportFormat::HtmlReport;
        std::ostringstream html;
        const CodeExportResult htmlResult = GenerateCodeExport(report, dis, html);
        CHECK(htmlResult.success &&
              html.str().find("<!doctype html>") != std::string::npos &&
              html.str().find("9bad.name") != std::string::npos,
              "HTML report uses the same decompiled function snapshot");

        report.format = CodeExportFormat::MarkdownReport;
        report.functions.clear();
        std::ostringstream metadataOnly;
        const CodeExportResult metadataOnlyResult =
            GenerateCodeExport(report, dis, metadataOnly);
        CHECK(metadataOnlyResult.success &&
              metadataOnly.str().find("# Analysis report: Fixture report") !=
                  std::string::npos &&
              metadataOnly.str().find("Decompiled functions") == std::string::npos,
              "report export remains useful when no analyst-named functions were selected");

        CodeExportRequest stale = req;
        stale.expectedImageRevision = bin.imageRevision() + 1;
        std::ostringstream rejected;
        const CodeExportResult invalidated =
            GenerateCodeExport(stale, dis, rejected);
        CHECK(!invalidated.success && invalidated.imageInvalidated &&
              !invalidated.cancelled,
              "image invalidation is distinct from user cancellation");
    }

    // Full ASM sweep: labels/comments survive, and an undecodable byte becomes db
    // rather than truncating the remainder of the executable section.
    {
        ExportStubDisasm dis;
        CodeExportRequest a = req;
        a.format = CodeExportFormat::Assembly;
        std::ostringstream text;
        CodeExportResult r = GenerateCodeExport(a, dis, text);
        const std::string s = text.str();
        CHECK(r.success, "whole-program ASM generator succeeds");
        CHECK(s.find("9bad_name:") != std::string::npos, "ASM has sanitized function label");
        CHECK(s.find("analyst entry comment") != std::string::npos, "ASM has analyst comment");
        CHECK(s.find("db 0xFF ; decode failure") != std::string::npos,
              "ASM emits db and continues on decode failure");
        CHECK(s.find("0000000000001007") != std::string::npos, "ASM sweeps the complete executable range");
    }

    // Fixed-width ARM-family exports recover by a whole word after malformed
    // data. The directive contains the complete failed word and the next aligned
    // instruction remains decodable.
    {
        const std::string fixedPath = "ds_code_export_fixed.bin";
        const uint8_t fixedBytes[] = { 0xFF,0xFF,0xFF,0xFF, 0x00,0x00,0x00,0x00 };
        { std::ofstream f(fixedPath, std::ios::binary | std::ios::trunc);
          f.write((const char*)fixedBytes, sizeof(fixedBytes)); }
        BinaryFile fixedBin;
        CHECK(fixedBin.loadRaw(fixedPath, 0x80000000ull), "load fixed-width export fixture");
        CodeExportRequest a;
        a.binary = &fixedBin; a.engine = Engine::Capstone; a.arch = Arch::ARM;
        a.format = CodeExportFormat::Assembly;
        a.expectedImageRevision = fixedBin.imageRevision();
        std::ostringstream text;
        FixedWidthExportDisasm dis;
        const CodeExportResult r = GenerateCodeExport(a, dis, text);
        const std::string s = text.str();
        CHECK(r.success, "fixed-width ASM generator succeeds after malformed word");
        CHECK(s.find("db 0xFF, 0xFF, 0xFF, 0xFF") != std::string::npos,
              "fixed-width ASM emits one complete-word decode-failure directive");
        CHECK(s.find("0000000080000004") != std::string::npos &&
              s.find("nop") != std::string::npos,
              "fixed-width ASM resumes at the next aligned instruction");
        fs::remove(fixedPath);
    }

    // Real-mode firmware remains fully exportable as ASM and as conservative
    // readable pseudocode.  The self-contained C transform stays restricted to
    // the architectures whose data-flow and ABI model it can represent safely.
    {
        ExportStubDisasm dis;
        CodeExportRequest a = req;
        a.arch = Arch::X86_16;
        a.format = CodeExportFormat::Assembly;
        std::ostringstream asmText;
        CHECK(GenerateCodeExport(a, dis, asmText).success,
              "x86-16 supports whole-image assembly export");
        a.format = CodeExportFormat::C;
        a.cStyle = CodeExportCStyle::Readable;
        std::ostringstream cText;
        CodeExportResult c = GenerateCodeExport(a, dis, cText);
        CHECK(c.success && cText.str().find("__asm") != std::string::npos,
              "x86-16 readable pseudocode preserves raw instructions");
        a.cStyle = CodeExportCStyle::Compilable;
        std::ostringstream compilable;
        c = GenerateCodeExport(a, dis, compilable);
        CHECK(!c.success && c.message.find("x86/x64") != std::string::npos,
              "x86-16 rejects the self-contained C export path clearly");
    }

    // Function scope is exact, including a nonzero selected VA (the Core path also
    // treats VA zero as valid because scope is explicit rather than sentinel-based).
    {
        ExportStubDisasm dis;
        CodeExportRequest a = req;
        a.format = CodeExportFormat::Assembly; a.scope = CodeExportScope::Function;
        a.functionVA = 0x1004;
        std::ostringstream text;
        CodeExportResult r = GenerateCodeExport(a, dis, text);
        CHECK(r.success, "per-function ASM generator succeeds");
        CHECK(text.str().find("0000000000001004") != std::string::npos &&
              text.str().find("0000000000001000") == std::string::npos,
              "per-function ASM includes only the exact selected function");
    }

    // Readable mode concatenates every selected function without applying the
    // compilable transform: analyst display names and raw pseudo-C remain intact.
    {
        ExportStubDisasm dis;
        CodeExportRequest c = req;
        c.format = CodeExportFormat::C; c.cStyle = CodeExportCStyle::Readable;
        std::ostringstream text;
        CodeExportResult r = GenerateCodeExport(c, dis, text);
        const std::string s = text.str();
        CHECK(r.success, "readable C generator succeeds");
        CHECK(s.find("9bad.name") != std::string::npos &&
              s.find("9bad-name") != std::string::npos,
              "readable whole-program C exports every function without sanitizing display names");
        CHECK(s.find("__asm") != std::string::npos && s.find("DS_UNMODELED") == std::string::npos,
              "readable mode preserves the decompiler's original pseudo-C body");
        CHECK(s.find("analyst entry comment") != std::string::npos,
              "readable C carries the function-level analyst comment");
    }

    // Persisted prototypes are complete declarations, while the decompiler's
    // historical signature input omitted the name. Structural normalization at
    // the shared job boundary must select the current analyst name exactly once.
    {
        ExportStubDisasm dis;
        CodeExportRequest c = req;
        c.format = CodeExportFormat::Pseudocode;
        c.cStyle = CodeExportCStyle::Readable;
        c.scope = CodeExportScope::Function;
        c.functionVA = 0x1000;
        c.functions.resize(1);
        c.functions[0].name = "renamed_root";
        c.functions[0].signature = "void analyst_root(void)";
        c.functions[0].callingConvention = "__stdcall";
        c.names[0x1000] = "renamed_root";
        std::ostringstream text;
        const CodeExportResult result = GenerateCodeExport(c, dis, text);
        const std::string output = text.str();
        CHECK(result.success, "readable export accepts a complete persisted prototype");
        CHECK(output.find("void __stdcall renamed_root(void)") != std::string::npos,
              "persisted prototype, convention, and current name form one declaration");
        CHECK(output.find("analyst_rootrenamed_root") == std::string::npos &&
              output.find("analyst_root(void) renamed_root") == std::string::npos,
              "persisted declarator name is never duplicated or concatenated");
    }

    // Python is an explicit readable export style backed by the same immutable
    // worker snapshot. It is source-oriented pseudocode, not the compilable-C
    // transform, and therefore remains available for non-x86 decoders.
    {
        ExportStubDisasm dis;
        CodeExportRequest python = req;
        python.format = CodeExportFormat::Pseudocode;
        python.cStyle = CodeExportCStyle::Python;
        python.scope = CodeExportScope::Function;
        python.functionVA = 0x1000;
        python.arch = Arch::ARM64;
        std::ostringstream text;
        const CodeExportResult result = GenerateCodeExport(python, dis, text);
        const std::string output = text.str();
        CHECK(result.success, "Python-style pseudocode export supports a non-x86 target");
        CHECK(output.find("# DisasmStudio readable Python-style pseudocode export") !=
                  std::string::npos && output.find("def ") != std::string::npos,
              "Python-style export has an explicit format and Python function header");
        CHECK(output.find("self-contained compilable C") == std::string::npos,
              "Python-style export never enters the compilable-C transform");
    }

    // Readable and Python export use the normal High caller and retain the
    // exact general typed body. This memory stream cannot use the scalar model.
    {
        const std::string typedPath = "ds_code_export_typed_memory.bin";
        const uint8_t typedBytes[] = {0x8B, 0x01, 0x83, 0xC0, 0x64, 0x89, 0x02, 0xC3};
        { std::ofstream file(typedPath, std::ios::binary);
          file.write(reinterpret_cast<const char*>(typedBytes), sizeof(typedBytes)); }
        BinaryFile typedImage;
        CHECK(typedImage.loadRaw(typedPath, 0x5000), "load exact typed memory export fixture");
        const std::string signature = "uint32_t __fastcall typed_memory_export(uint32_t *source, uint32_t *destination)";
        TypedMemoryExportDisasm decoder;
        DecoderConfig config; config.engine = Engine::Zydis; config.arch = Arch::X64;
        const auto canonical = DecompileRegion(typedImage, decoder, config, 0x5000, 0x5008, nullptr, signature);
        CHECK(canonical.generalPresentation && canonical.outputTokensOwned && canonical.complete,
              "export fixture reaches the complete general typed default route");
        CodeExportRequest typed;
        typed.binary = &typedImage; typed.engine = Engine::Zydis; typed.arch = Arch::X64;
        typed.expectedImageRevision = typedImage.imageRevision();
        typed.format = CodeExportFormat::Pseudocode;
        typed.functions = {{0x5000, sizeof(typedBytes), "typed_memory_export", signature}};
        for (const auto style : {CodeExportCStyle::Readable, CodeExportCStyle::Python}) {
            typed.cStyle = style;
            std::ostringstream text;
            CHECK(GenerateCodeExport(typed, decoder, text).success, "default typed readable export succeeds");
            const auto body = style == CodeExportCStyle::Python ? DecompileToPython(canonical).text : canonical.text;
            CHECK(text.str().find(body) != std::string::npos &&
                  text.str().find("load32(") != std::string::npos && text.str().find("store32(") != std::string::npos,
                  "readable export contains the exact default typed load/store body in the selected language");
            typed.functions[0].ownershipTruncated = true;
            std::ostringstream partial;
            CHECK(GenerateCodeExport(typed, decoder, partial).success, "incomplete typed readable export remains available");
            const std::string prefix = style == CodeExportCStyle::Python ? "# WARNING: " : "// WARNING: ";
            CHECK(partial.str().find(prefix + "incomplete decompilation: ") != std::string::npos &&
                  partial.str().find("function ownership discovery was truncated") != std::string::npos,
                  "both readable export languages visibly retain typed ownership truncation");
            typed.functions[0].ownershipTruncated = false;
        }
        std::remove(typedPath.c_str());
    }

    // Readable export consumes the same immutable analyst type snapshot as the UI.
    {
        ExportStubDisasm dis;
        CodeExportRequest typed = req;
        typed.format = CodeExportFormat::C;
        typed.cStyle = CodeExportCStyle::Readable;
        TypeDefinition scalar;
        scalar.id = 1; scalar.name = "SavedValue"; scalar.sizeBytes = 8;
        TypeDefinition signature;
        signature.id = 2; signature.name = "SavedSignature";
        signature.kind = TypeKind::Function; signature.sizeBytes = 0;
        signature.returnType = 1; signature.callingConvention = "win64";
        signature.parameters.push_back({1, "saved_argument", 1, 0});
        typed.typeRegistry.types = {scalar, signature};
        typed.typeRegistry.functions = {{0x1000, 2}};
        std::ostringstream output;
        CHECK(GenerateCodeExport(typed, dis, output).success &&
              output.str().find("SavedValue 9bad.name(SavedValue saved_argument)") != std::string::npos,
              "readable export preserves the analyst signature and parameter name");
        for (const auto format : {CodeExportFormat::HtmlReport, CodeExportFormat::MarkdownReport}) {
            typed.format = format;
            std::ostringstream report;
            CHECK(GenerateCodeExport(typed, dis, report).success &&
                  report.str().find("SavedValue 9bad.name(SavedValue saved_argument)") != std::string::npos &&
                  report.str().find("__int64 (a1)") == std::string::npos,
                  "report declaration and pseudocode preserve the same analyst signature");
        }
    }

    // Discovery provenance, confidence, noncontiguous chunks, and ownership
    // truncation remain visible in every export representation.
    {
        ExportStubDisasm dis;
        CodeExportRequest metadata = req;
        metadata.scope = CodeExportScope::Function;
        metadata.functionVA = 0x1000;
        metadata.functions.resize(1);
        metadata.functions[0].chunks = {{0x1000, 2}, {0x1004, 2}};
        metadata.functions[0].ownershipTruncated = true;
        metadata.functions[0].seedKind = FunctionSeedKind::Analyst;
        metadata.functions[0].boundaryConfidence =
            FunctionBoundaryConfidence::Reconciled;
        auto checkMetadata = [&](CodeExportFormat format, CodeExportCStyle style,
                                 const char* label) {
            metadata.format = format;
            metadata.cStyle = style;
            std::ostringstream text;
            CodeExportResult result = GenerateCodeExport(metadata, dis, text);
            const std::string output = text.str();
            CHECK(result.success, label);
            CHECK(output.find("seed=analyst") != std::string::npos, label);
            CHECK(output.find("boundary=reconciled") != std::string::npos, label);
            CHECK(output.find("ownership=truncated") != std::string::npos, label);
            CHECK(output.find("chunks=2 [0x1000+0x2, 0x1004+0x2]") !=
                  std::string::npos, label);
        };
        checkMetadata(CodeExportFormat::Assembly, CodeExportCStyle::Readable,
                      "ASM retains function discovery metadata");
        checkMetadata(CodeExportFormat::C, CodeExportCStyle::Readable,
                      "readable C retains function discovery metadata");
        checkMetadata(CodeExportFormat::C, CodeExportCStyle::Compilable,
                      "compilable C retains function discovery metadata");
    }

    // Compilable mode produces a self-contained C11 unit, sanitizes/collision-
    // de-dups symbols, stubs external calls, neutralizes comment terminators, and
    // translates unmodeled assembly / LEA forms to portable helpers.
    {
        ExportStubDisasm dis;
        CodeExportRequest c = req;
        c.format = CodeExportFormat::C; c.cStyle = CodeExportCStyle::Compilable;
        std::ostringstream text;
        CodeExportResult r = GenerateCodeExport(c, dis, text);
        const std::string s = text.str();
        CHECK(r.success, "compilable C generator succeeds");
        CHECK(s.find("#include <stdint.h>") != std::string::npos &&
              s.find("typedef uintptr_t ds_word_t") != std::string::npos,
              "compilable C has a self-contained portable preamble");
        CHECK(s.find("static int64_t sym_9bad_name(") != std::string::npos,
              "raw legacy signatures remain supported while the symbol is sanitized");
        CHECK(s.find("sym_9bad_name_1004") != std::string::npos,
              "sanitized symbol collisions receive a deterministic VA suffix");
        CHECK(s.find("KERNEL32_Create_FileW") != std::string::npos,
              "external punctuation is sanitized and a call stub is emitted");
        CHECK(s.find("DS_UNMODELED") != std::string::npos && s.find("DS_ADDR") != std::string::npos,
              "unsupported instructions and address expressions use portable helpers");
        CHECK(s.find("fixture */ still") == std::string::npos,
              "analyst-controlled comment terminators are neutralized");
    }

    // Compilable mode consumes the shared structural prototype first and only
    // parses the raw signature as a compatibility fallback. Return/parameter
    // types survive as portable C; non-standard calling conventions remain
    // explicit metadata rather than poisoning the C11 declarator.
    {
        const std::string prototypeSourcePath = "ds_code_export_prototypes.c";
        const std::string prototypeObjPath = "ds_code_export_prototypes.obj";
        const std::string prototypeLogPath = "ds_code_export_prototypes.log";
        FunctionPrototype voidPrototype;
        FunctionPrototype typedPrototype;
        CHECK(ParseFunctionPrototype("void __stdcall analyst_root(void)", voidPrototype),
              "parse persisted void/stdcall prototype fixture");
        CHECK(ParseFunctionPrototype(
                  "uint32_t typed_root(uint16_t count, const char *buffer)",
                  typedPrototype),
              "parse typed-parameter prototype fixture");

        CodeExportRequest structural = req;
        structural.format = CodeExportFormat::C;
        structural.cStyle = CodeExportCStyle::Compilable;
        structural.functions.clear();
        structural.names.clear();
        structural.names[0x2000] = "KERNEL32.Create-FileW";

        CodeExportFunction analyst;
        analyst.address = 0x1000;
        analyst.size = 4;
        analyst.name = "analyst_root";
        analyst.signature = "uint64_t stale_signature(uint64_t stale)";
        analyst.prototype =
            std::make_shared<const FunctionPrototype>(std::move(voidPrototype));
        structural.functions.push_back(std::move(analyst));
        structural.names[0x1000] = "analyst_root";

        CodeExportFunction typed;
        typed.address = 0x1004;
        typed.size = 4;
        typed.name = "typed_root";
        typed.signature = "void stale_typed(void)";
        typed.prototype =
            std::make_shared<const FunctionPrototype>(std::move(typedPrototype));
        structural.functions.push_back(std::move(typed));
        structural.names[0x1004] = "typed_root";

        ExportStubDisasm dis;
        std::ostringstream text;
        const CodeExportResult result =
            GenerateCodeExport(structural, dis, text);
        const std::string source = text.str();
        CHECK(result.success, "structural-prototype compilable C generation succeeds");
        CHECK(source.find("static void analyst_root(void)") != std::string::npos &&
              source.find("return (void)") == std::string::npos,
              "persisted void return and explicit void parameter list shape are retained");
        CHECK(source.find("Prototype: void __stdcall analyst_root(void)") !=
                  std::string::npos &&
              source.find("Calling convention: __stdcall (metadata only;") !=
                  std::string::npos,
              "calling convention remains visible without non-standard C syntax");
        CHECK(source.find(
                  "static uint32_t typed_root(uint16_t ds_param1, const char* ds_param2)") !=
                  std::string::npos &&
              source.find("ds_word_t a1 = (ds_word_t)(uintptr_t)(ds_param1);") !=
                  std::string::npos &&
              source.find("ds_word_t a2 = (ds_word_t)(uintptr_t)(ds_param2);") !=
                  std::string::npos,
              "typed parameters retain their shapes and receive IR-compatible aliases");
        CHECK(source.find("stale_signature") == std::string::npos &&
              source.find("stale_typed") == std::string::npos,
              "shared FunctionPrototype is authoritative over stale raw signature text");

        { std::ofstream file(prototypeSourcePath,
                             std::ios::binary | std::ios::trunc);
          file << source; }
#ifdef _WIN32
        const std::string compilePrototype =
            "cl /nologo /std:c11 /TC /c \"" + prototypeSourcePath + "\" /Fo\"" +
            prototypeObjPath + "\" >\"" + prototypeLogPath + "\" 2>&1";
#else
        const std::string compilePrototype =
            "cc -std=c11 -c \"" + prototypeSourcePath + "\" -o \"" +
            prototypeObjPath + "\" >\"" + prototypeLogPath + "\" 2>&1";
#endif
        const int compilePrototypeRc = std::system(compilePrototype.c_str());
        if (compilePrototypeRc != 0)
            std::fprintf(stderr, "Structural-prototype C compiler output:\n%s\n",
                         slurp(prototypeLogPath).c_str());
        CHECK(compilePrototypeRc == 0,
              "structural void/stdcall and typed-parameter export compiles as C11");
        std::remove(prototypeSourcePath.c_str());
        std::remove(prototypeObjPath.c_str());
        std::remove(prototypeLogPath.c_str());
    }

    // Internal calls are reconciled with the same authoritative prototypes.
    // Missing fixed arguments remain visibly unknown, surplus heuristic
    // expressions are evaluated before the fixed-arity call, and surviving
    // void/floating DataFlow values lower without inventing typed results.
    {
        const std::string callImagePath = "ds_code_export_prototype_calls.bin";
        const std::string callSourcePath = "ds_code_export_prototype_calls.c";
        const std::string callObjPath = "ds_code_export_prototype_calls.obj";
        const std::string callLogPath = "ds_code_export_prototype_calls.log";
        const uint8_t callBytes[] = {
            0x01,0x03,                         // void callee
            0x01,0x03,                         // typed callee
            0x20,0x22,0x21,0x23,               // void value + missing-arg call
            0x01,0x24,0x27,0x28,0x24,0x25,     // call-valued third argument
            0x21,0x23,0x03,                    // surplus-arg call + return
            0x01,0x03,                         // malformed variadic prototype
            0x01,0x03,                         // pointer-returning callee
            0x01,0x03,                         // floating-returning callee
            0x29,0x22,0x2A,0x23,0x03,          // both results used as words
            0x2B,0x2C,0x03                     // lexer-sensitive raw text
        };
        { std::ofstream file(callImagePath, std::ios::binary | std::ios::trunc);
          file.write((const char*)callBytes, sizeof(callBytes)); }
        BinaryFile callBin;
        CHECK(callBin.loadRaw(callImagePath, 0x4000),
              "load typed internal-call export fixture");

        FunctionPrototype voidCalleePrototype;
        FunctionPrototype typedCalleePrototype;
        FunctionPrototype callerPrototype;
        FunctionPrototype pointerCalleePrototype;
        FunctionPrototype floatingCalleePrototype;
        FunctionPrototype bridgeCallerPrototype;
        CHECK(ParseFunctionPrototype("void void_callee(void)", voidCalleePrototype),
              "parse authoritative void callee fixture");
        CHECK(ParseFunctionPrototype(
                  "uint32_t typed_callee(uint16_t left, const char *right)",
                  typedCalleePrototype),
              "parse authoritative typed callee fixture");
        CHECK(ParseFunctionPrototype("uint64_t caller(void)", callerPrototype),
              "parse typed caller fixture");
        callerPrototype.callingConvention = "__fastcall";
        CHECK(ParseFunctionPrototype("const char *pointer_callee(void)",
                                     pointerCalleePrototype),
              "parse pointer-returning callee fixture");
        CHECK(ParseFunctionPrototype("double floating_callee(void)",
                                     floatingCalleePrototype),
              "parse floating-returning callee fixture");
        CHECK(ParseFunctionPrototype("uint64_t return_bridge_caller(void)",
                                     bridgeCallerPrototype),
              "parse non-word return bridge caller fixture");
        bridgeCallerPrototype.callingConvention = "__fastcall";

        const std::vector<std::string> commentInput = {
            "    /* typed_callee(9, 9)",
            "       value = typed_callee(7, 8);",
            "    */ result = lhs > typed_callee(1 /* ) , */ , 2);",
            "    pointer->typed_callee(3, 4);",
            "    object.typed_callee(5, 6);",
        };
        const std::vector<std::string> commentCalls =
            NormalizeCodeExportCallsForTest(commentInput, "typed_callee",
                                            typedCalleePrototype);
        CHECK(commentCalls.size() == commentInput.size() &&
              commentCalls[0] == commentInput[0] &&
              commentCalls[1] == commentInput[1],
              "known-call normalization preserves continued block-comment text");
        CHECK(commentCalls.size() == commentInput.size() &&
              commentCalls[2].find(
                  "lhs > (ds_word_t)(typed_callee(") != std::string::npos &&
              commentCalls[2].find("1 /* ) , */") != std::string::npos,
              "comparison calls normalize and comment punctuation cannot close or split them");
        CHECK(commentCalls.size() == commentInput.size() &&
              commentCalls[3] == commentInput[3] &&
              commentCalls[4] == commentInput[4],
              "only exact dot and arrow member calls bypass internal-call normalization");

        FunctionPrototype voidReturnPrototype;
        CHECK(ParseFunctionPrototype("void void_return_bridge(void)",
                                     voidReturnPrototype),
              "parse authoritative void return fixture");
        const std::vector<std::string> voidReturnLines =
            NormalizeCodeExportFunctionForTest(
                "ds_word_t void_return_bridge(void)\n{\n"
                "    return side_effect(); /* = 0x1 */\n}\n",
                "void_return_bridge", voidReturnPrototype);
        CHECK(voidReturnLines.size() == 1 &&
              voidReturnLines[0].find(
                  "(void)(side_effect()); return; /* = 0x1 */") !=
                  std::string::npos,
              "void return lowering preserves expression side effects and trailing evidence");

        const std::vector<std::string> pointerReturnLines =
            NormalizeCodeExportFunctionForTest(
                "ds_word_t pointer_return_bridge(void)\n{\n"
                "    return rax; /* = 0x1234 */\n}\n",
                "pointer_return_bridge", pointerCalleePrototype);
        CHECK(pointerReturnLines.size() == 1 &&
              pointerReturnLines[0].find(
                  "return (const char*)(uintptr_t)(rax); /* = 0x1234 */") !=
                  std::string::npos,
              "typed return lowering parses the statement before a trailing comment");

        FunctionPrototype invalidVariadic;
        invalidVariadic.returnType = "int";
        invalidVariadic.declaratorName = "invalid_variadic";
        invalidVariadic.parameters = { "..." };

        CodeExportRequest calls;
        calls.binary = &callBin;
        calls.engine = Engine::Zydis;
        calls.arch = Arch::X64;
        calls.format = CodeExportFormat::C;
        calls.cStyle = CodeExportCStyle::Compilable;
        calls.sourceName = "typed internal call fixture";
        calls.expectedImageRevision = callBin.imageRevision();
        auto addFunction = [&](uint64_t address, uint32_t size, const char* name,
                               FunctionPrototype prototype) {
            CodeExportFunction function;
            function.address = address;
            function.size = size;
            function.name = name;
            function.prototype = std::make_shared<const FunctionPrototype>(
                std::move(prototype));
            calls.functions.push_back(std::move(function));
            calls.names[address] = name;
        };
        addFunction(0x4000, 2, "void_callee", std::move(voidCalleePrototype));
        addFunction(0x4002, 2, "typed_callee", std::move(typedCalleePrototype));
        addFunction(0x4004, 13, "caller", std::move(callerPrototype));
        addFunction(0x4011, 2, "invalid_variadic", std::move(invalidVariadic));
        addFunction(0x4013, 2, "pointer_callee",
                    std::move(pointerCalleePrototype));
        addFunction(0x4015, 2, "floating_callee",
                    std::move(floatingCalleePrototype));
        addFunction(0x4017, 5, "return_bridge_caller",
                    std::move(bridgeCallerPrototype));
        FunctionPrototype lexerPrototype;
        CHECK(ParseFunctionPrototype("uint64_t lexer_sensitive(void)", lexerPrototype),
              "parse lexer-sensitive export fixture");
        addFunction(0x401C, 3, "lexer_sensitive", std::move(lexerPrototype));

        PrototypeCallExportDisasm dis;
        std::ostringstream text;
        const CodeExportResult result = GenerateCodeExport(calls, dis, text);
        const std::string source = text.str();
        CHECK(result.success, "typed internal-call compilable C generation succeeds");
        const size_t voidCall = source.find(
            "void_callee(), (ds_word_t)0");
        CHECK(voidCall != std::string::npos &&
              source.find("= void_callee(") == std::string::npos,
              "surviving void-call values retain evaluation plus a deterministic sentinel");
        CHECK(source.find("DS_UNKNOWN_VALUE(\"missing argument 1 for typed_callee\")") !=
                  std::string::npos &&
              source.find("DS_UNKNOWN_VALUE(\"missing argument 2 for typed_callee\")") !=
                  std::string::npos &&
              source.find(
                  "typed_callee((uint16_t)(uintptr_t)(0), (const char*)(uintptr_t)(0))") ==
                  std::string::npos,
              "known typed calls label absent fixed arguments as unmodeled values");
        const size_t callerBody = source.find("static uint64_t caller(void)\n{");
        const size_t callerEnd = source.find("/* Original symbol: invalid_variadic", callerBody);
        std::vector<unsigned> typedCallArities;
        for (size_t call = source.find("typed_callee(", callerBody);
             call != std::string::npos && call < callerEnd;
             call = source.find("typed_callee(", call + 1)) {
            const size_t open = call + std::string("typed_callee").size();
            unsigned depth = 0, commas = 0;
            bool content = false;
            for (size_t i = open; i < source.size(); ++i) {
                const char ch = source[i];
                if (ch == '(') { if (depth == 1) content = true; ++depth; continue; }
                if (ch == ')' && depth && !--depth) {
                    typedCallArities.push_back(content ? commas + 1 : 0);
                    break;
                }
                if (depth == 1 && ch == ',') ++commas;
                if (depth == 1 && ch != ',' && ch != ' ' && ch != '\t' &&
                    ch != '\r' && ch != '\n') content = true;
            }
        }
        CHECK(typedCallArities.size() == 2 && typedCallArities[0] == 2 &&
              typedCallArities[1] == 2 &&
              source.find("(uint16_t)(uintptr_t)(", callerBody) < callerEnd &&
              source.find("(const char*)(uintptr_t)(", callerBody) < callerEnd &&
              source.find("(ds_word_t)(typed_callee(", callerBody) < callerEnd &&
              source.find("(ds_word_t)(uintptr_t)(typed_callee(", callerBody) ==
                  std::string::npos,
              "known typed calls cast fixed arguments to their structural types");
        const size_t evaluatedSurplus = source.find("(void)(umullo64(", callerBody);
        const size_t callAfterSurplus = evaluatedSurplus == std::string::npos
            ? std::string::npos : source.find("typed_callee(", evaluatedSurplus);
        if (evaluatedSurplus == std::string::npos && callerBody != std::string::npos &&
            callerEnd != std::string::npos)
            std::fprintf(stderr, "Typed caller output:\n%.*s\n",
                         (int)(callerEnd - callerBody), source.data() + callerBody);
        CHECK(evaluatedSurplus != std::string::npos &&
              callAfterSurplus != std::string::npos && callAfterSurplus < callerEnd,
              "call-valued surplus arguments are evaluated before the fixed-arity call");
        CHECK(source.find("static int invalid_variadic()") != std::string::npos &&
              source.find("static int invalid_variadic(...)") == std::string::npos,
              "zero-fixed variadic metadata fails closed to an unspecified C parameter list");
        CHECK(source.find(
                  "(ds_word_t)(uintptr_t)(pointer_callee())") != std::string::npos,
              "pointer returns cross the word-valued IR boundary through uintptr_t");
        const size_t floatingCall = source.find("floating_callee(),");
        const size_t floatingUnknown = floatingCall == std::string::npos
            ? std::string::npos
            : source.find("DS_UNKNOWN_VALUE(\"floating return from floating_callee "
                          "cannot be represented as ds_word_t\")", floatingCall);
        CHECK(floatingCall != std::string::npos &&
              floatingUnknown != std::string::npos &&
              source.find("(uintptr_t)(floating_callee(") == std::string::npos &&
              source.find("(ds_word_t)(floating_callee(") == std::string::npos,
              "floating calls are evaluated but their result is not numerically coerced");
        CHECK(source.find("DS_UNKNOWN_FLOAT(\"floating return value for floating_callee "
                          "is unmodeled\")") != std::string::npos &&
              source.find("return (double)(uintptr_t)") == std::string::npos,
              "floating function bodies fail closed without word-to-float conversion");
        CHECK(source.find("\\\"__int32 _rotl( a*(b\\\"") != std::string::npos &&
              source.find("my__int32_symbol") != std::string::npos &&
              source.find("custom_bswap(x)") != std::string::npos &&
              source.find("'_rotr('") != std::string::npos &&
              source.find("/* __int64 bswap(") != std::string::npos &&
              source.find("__int16 _rotr( &( */ // __int8 bswap(") !=
                  std::string::npos,
              "lexer-aware normalization preserves literals, comments, and larger identifiers");

        { std::ofstream file(callSourcePath, std::ios::binary | std::ios::trunc);
          file << source; }
#ifdef _WIN32
        const std::string compileCalls =
            "cl /nologo /std:c11 /TC /c \"" + callSourcePath + "\" /Fo\"" +
            callObjPath + "\" >\"" + callLogPath + "\" 2>&1";
#else
        const std::string compileCalls =
            "cc -std=c11 -c \"" + callSourcePath + "\" -o \"" + callObjPath +
            "\" >\"" + callLogPath + "\" 2>&1";
#endif
        const int compileCallsRc = std::system(compileCalls.c_str());
        if (compileCallsRc != 0)
            std::fprintf(stderr, "Typed-call C compiler output:\n%s\n",
                         slurp(callLogPath).c_str());
        CHECK(compileCallsRc == 0,
              "void-result and mismatched-arity internal calls compile as C11");
        std::remove(callImagePath.c_str());
        std::remove(callSourcePath.c_str());
        std::remove(callObjPath.c_str());
        std::remove(callLogPath.c_str());
    }

    // Service path: private decoder, background temp output, result pickup, and
    // successful final commit. The generated translation unit is then compiled by
    // the platform C compiler, making "compilable" an executable contract.
    {
        CodeExportService svc([](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            return std::make_unique<ExportStubDisasm>();
        });
        CodeExportRequest c = req;
        c.format = CodeExportFormat::C; c.cStyle = CodeExportCStyle::Compilable;
        c.outputPath = outPath;
        CHECK(svc.request(std::move(c)), "background service accepts an idle request");
        const auto completionDeadline = std::chrono::steady_clock::now() +
            std::chrono::seconds(5);
        while (svc.progress().phase != CodeExportPhase::Idle &&
               std::chrono::steady_clock::now() < completionDeadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        CHECK(svc.progress().phase == CodeExportPhase::Idle && svc.pending(),
              "completed but undrained result remains owned by its original request");
        CodeExportRequest blocked = req;
        blocked.outputPath = outPath;
        CHECK(!svc.request(std::move(blocked)),
              "a second action cannot relabel an undrained export result");
        CodeExportResult result;
        bool have = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline && !have) {
            have = svc.tryTakeResult(result);
            if (!have) std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        CHECK(have && result.success, "background service returns a successful result");
        CHECK(!svc.pending() && svc.progress().phase == CodeExportPhase::Idle,
              "service returns to Idle after final commit");
        CHECK(fs::exists(outPath) && slurp(outPath).find("self-contained compilable C") != std::string::npos,
              "service commits the complete generated file");
        bool tempLeft = false;
        for (const auto& e : fs::directory_iterator("."))
            if (e.path().filename().string().find("ds_code_export_generated.c.disasmstudio-") == 0)
                tempLeft = true;
        CHECK(!tempLeft, "service leaves no temporary or backup file after commit");
        svc.cancelAndWaitIdle();
    }

    // One-operand MUL/IMUL emits both halves for every native width. Compilable
    // C supplies exact helpers and lowers pseudo-C partial-register lvalues to
    // full-width masked updates. Compile and execute the generated unit so the
    // portable 64-bit limb implementation is checked as behavior, not just text.
    {
        const std::string multiplyImagePath = "ds_code_export_multiply.bin";
        const std::string multiplySourcePath = "ds_code_export_multiply_runtime.c";
        const std::string multiplyExePath = "ds_code_export_multiply_runtime.exe";
        const std::string multiplyObjPath = "ds_code_export_multiply_runtime.obj";
        const std::string multiplyLogPath = "ds_code_export_multiply_runtime.log";
        const uint8_t operations[] = { 0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19 };
        std::vector<uint8_t> multiplyBytes;
        for (uint8_t operation : operations) {
            multiplyBytes.push_back(0x10);
            multiplyBytes.push_back(0x11);
            multiplyBytes.push_back(operation);
            multiplyBytes.push_back(0x03);
        }
        { std::ofstream file(multiplyImagePath, std::ios::binary | std::ios::trunc);
          file.write((const char*)multiplyBytes.data(),
                     (std::streamsize)multiplyBytes.size()); }

        BinaryFile multiplyBin;
        CHECK(multiplyBin.loadRaw(multiplyImagePath, 0x3000),
              "load one-operand multiply export fixture");
        CodeExportRequest multiply;
        multiply.binary = &multiplyBin;
        multiply.engine = Engine::Zydis;
        multiply.arch = Arch::X64;
        multiply.format = CodeExportFormat::C;
        multiply.cStyle = CodeExportCStyle::Compilable;
        multiply.sourceName = "one-operand multiply fixture";
        multiply.expectedImageRevision = multiplyBin.imageRevision();
        const char* names[] = {
            "mul_u8", "imul_s8", "mul_u16", "imul_s16",
            "mul_u32", "imul_s32", "mul_u64", "imul_s64"
        };
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
            const uint64_t address = 0x3000 + i * 4;
            CodeExportFunction function;
            function.address = address;
            function.size = 4;
            function.name = names[i];
            function.signature = "__int64 ()";
            multiply.functions.push_back(std::move(function));
            multiply.names[address] = names[i];
        }

        MultiplyExportDisasm multiplyDis;
        std::ostringstream generated;
        const CodeExportResult multiplyResult =
            GenerateCodeExport(multiply, multiplyDis, generated);
        const std::string multiplySource = generated.str();
        CHECK(multiplyResult.success,
              "compilable C generates all one-operand MUL/IMUL widths");
        CHECK(multiplySource.find("static uint64_t umulhi64") != std::string::npos &&
              multiplySource.find("p00=a0*b0") != std::string::npos &&
              multiplySource.find("__int128") == std::string::npos,
              "64-bit high product uses portable 32-bit limbs without __int128");
        CHECK(multiplySource.find("umulhi8(local_mul_acc_") != std::string::npos &&
              multiplySource.find("smullo8(local_mul_acc_") != std::string::npos &&
              multiplySource.find("umulhi16(local_mul_acc_") != std::string::npos &&
              multiplySource.find("smullo16(local_mul_acc_") != std::string::npos &&
              multiplySource.find("umulhi32(local_mul_acc_") != std::string::npos &&
              multiplySource.find("smullo32(local_mul_acc_") != std::string::npos &&
              multiplySource.find("umulhi64(local_mul_acc_") != std::string::npos &&
              multiplySource.find("smullo64(local_mul_acc_") != std::string::npos,
              "generated bodies retain signed and unsigned high/low multiply semantics");
        CHECK(!hasMacroAssignment(multiplySource, "LOBYTE") &&
              !hasMacroAssignment(multiplySource, "BYTE1") &&
              !hasMacroAssignment(multiplySource, "LOWORD") &&
              multiplySource.find("& ~(ds_word_t)0xffu") != std::string::npos &&
              multiplySource.find("& ~(ds_word_t)0xff00u") != std::string::npos &&
              multiplySource.find("& ~(ds_word_t)0xffffu") != std::string::npos,
              "partial-register lvalues become masked full-register assignments");

        std::ofstream runtime(multiplySourcePath, std::ios::binary | std::ios::trunc);
        runtime << multiplySource;
        runtime << R"C(
int main(void)
{
    if (umullo8((uint8_t)0xffu,(uint8_t)2u)!=(uint8_t)0xfeu ||
        umulhi8((uint8_t)0xffu,(uint8_t)2u)!=(uint8_t)1u) return 1;
    if (umullo16((uint16_t)0xffffu,(uint16_t)2u)!=(uint16_t)0xfffeu ||
        umulhi16((uint16_t)0xffffu,(uint16_t)2u)!=(uint16_t)1u) return 2;
    if (umullo32(UINT32_C(0xffffffff),UINT32_C(2))!=UINT32_C(0xfffffffe) ||
        umulhi32(UINT32_C(0xffffffff),UINT32_C(2))!=UINT32_C(1)) return 3;
    if (umullo64(UINT64_C(0xffffffffffffffff),UINT64_C(2))!=UINT64_C(0xfffffffffffffffe) ||
        umulhi64(UINT64_C(0xffffffffffffffff),UINT64_C(2))!=UINT64_C(1)) return 4;
    if (umullo64(UINT64_C(0x123456789abcdef0),UINT64_C(0x0fedcba987654321))!=
            UINT64_C(0x2236d88fe5618cf0) ||
        umulhi64(UINT64_C(0x123456789abcdef0),UINT64_C(0x0fedcba987654321))!=
            UINT64_C(0x0121fa00ad77d742)) return 5;
    if (smullo8((uint8_t)0xfeu,(uint8_t)3u)!=(uint8_t)0xfau ||
        smulhi8((uint8_t)0xfeu,(uint8_t)3u)!=(uint8_t)0xffu) return 6;
    if (smullo16((uint16_t)0xfffeu,(uint16_t)3u)!=(uint16_t)0xfffau ||
        smulhi16((uint16_t)0xfffeu,(uint16_t)3u)!=(uint16_t)0xffffu) return 7;
    if (smullo32(UINT32_C(0xfffffffe),UINT32_C(3))!=UINT32_C(0xfffffffa) ||
        smulhi32(UINT32_C(0xfffffffe),UINT32_C(3))!=UINT32_C(0xffffffff)) return 8;
    if (smullo64(UINT64_C(0xfffffffffffffffe),UINT64_C(3))!=
            UINT64_C(0xfffffffffffffffa) ||
        smulhi64(UINT64_C(0xfffffffffffffffe),UINT64_C(3))!=
            UINT64_C(0xffffffffffffffff)) return 9;
    if (smullo64(UINT64_C(0x8000000000000000),UINT64_C(0xffffffffffffffff))!=
            UINT64_C(0x8000000000000000) ||
        smulhi64(UINT64_C(0x8000000000000000),UINT64_C(0xffffffffffffffff))!=
            UINT64_C(0)) return 10;
    if (mul_u8()!=12u || imul_s8()!=12u || mul_u16()!=12u || imul_s16()!=12u ||
        mul_u32()!=12u || imul_s32()!=12u || mul_u64()!=12u || imul_s64()!=12u)
        return 11;
    return 0;
}
)C";
        runtime.close();

#ifdef _WIN32
        const std::string multiplyCompile =
            "cl /nologo /std:c11 /TC \"" + multiplySourcePath + "\" /Fe\"" +
            multiplyExePath + "\" >\"" + multiplyLogPath + "\" 2>&1";
        const std::string multiplyRun = ".\\" + multiplyExePath;
#else
        const std::string multiplyCompile =
            "cc -std=c11 \"" + multiplySourcePath + "\" -o \"" + multiplyExePath +
            "\" >\"" + multiplyLogPath + "\" 2>&1";
        const std::string multiplyRun = "./" + multiplyExePath;
#endif
        const int multiplyCompileRc = std::system(multiplyCompile.c_str());
        if (multiplyCompileRc != 0)
            std::fprintf(stderr, "Multiply generated-C compiler output:\n%s\n",
                         slurp(multiplyLogPath).c_str());
        CHECK(multiplyCompileRc == 0,
              "one-operand multiply export compiles as portable C11");
        int multiplyRunRc = -1;
        if (multiplyCompileRc == 0) multiplyRunRc = std::system(multiplyRun.c_str());
        CHECK(multiplyRunRc == 0,
              "one-operand multiply helpers and generated functions run with exact semantics");

        std::remove(multiplyImagePath.c_str());
        std::remove(multiplySourcePath.c_str());
        std::remove(multiplyExePath.c_str());
        std::remove(multiplyObjPath.c_str());
        std::remove(multiplyLogPath.c_str());
    }

    // Report generation uses the same per-document worker and atomic commit as
    // code export. The decoder factory proves generation left the caller thread.
    {
        const std::thread::id callerThread = std::this_thread::get_id();
        auto usedWorker = std::make_shared<std::atomic<bool>>(false);
        CodeExportService svc([callerThread, usedWorker](Engine, Arch)
                              -> std::unique_ptr<IDisassembler> {
            usedWorker->store(std::this_thread::get_id() != callerThread,
                              std::memory_order_release);
            return std::make_unique<ExportStubDisasm>();
        });
        CodeExportRequest report = req;
        report.format = CodeExportFormat::MarkdownReport;
        report.outputPath = reportPath;
        report.report.title = "Background report";
        report.report.functionCount = 2;
        CHECK(svc.request(std::move(report)), "background service accepts analysis report");
        CodeExportResult result;
        CHECK(awaitExport(svc, result) && result.success,
              "background analysis report completes successfully");
        CHECK(usedWorker->load(std::memory_order_acquire),
              "analysis report decoder and generation run off the caller/UI thread");
        CHECK(slurp(reportPath).find("### 9bad.name") != std::string::npos,
              "atomically committed background report contains decompiled named functions");
        svc.cancelAndWaitIdle();
    }

    // Cancellation during report decompilation removes the worker-owned scratch
    // and leaves a pre-existing destination byte-for-byte unchanged.
    {
        { std::ofstream keep(reportCancelPath, std::ios::binary | std::ios::trunc);
          keep << "KEEP REPORT\n"; }
        auto entered = std::make_shared<std::atomic<bool>>(false);
        auto release = std::make_shared<std::atomic<bool>>(false);
        CodeExportService svc([entered, release](Engine, Arch)
                              -> std::unique_ptr<IDisassembler> {
            return std::make_unique<GateExportDisasm>(entered, release);
        });
        CodeExportRequest report = req;
        report.format = CodeExportFormat::MarkdownReport;
        report.outputPath = reportCancelPath;
        report.report.title = "Cancelled report";
        CHECK(svc.request(std::move(report)), "report cancellation service accepts request");
        const auto enterDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!entered->load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < enterDeadline)
            std::this_thread::yield();
        CHECK(entered->load(std::memory_order_acquire),
              "report decompilation is demonstrably in flight before cancellation");
        svc.cancel();
        release->store(true, std::memory_order_release);
        CodeExportResult result;
        CHECK(awaitExport(svc, result) && result.cancelled &&
              !result.imageInvalidated && !result.success,
              "cancelled report publishes an explicit cancelled result");
        CHECK(slurp(reportCancelPath) == "KEEP REPORT\n",
              "cancelled report leaves the existing destination unchanged");
        svc.cancelAndWaitIdle();
    }

    // A decoder factory is extension-shaped code even though the application
    // ships no plugin API.  An exception at that boundary must become a normal
    // failed result, and the owned worker must remain usable for a later export.
    {
        auto calls = std::make_shared<std::atomic<unsigned>>(0);
        CodeExportService svc([calls](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            if (calls->fetch_add(1, std::memory_order_acq_rel) == 0)
                throw std::runtime_error("injected decoder-factory failure");
            return std::make_unique<ExportStubDisasm>();
        });
        CodeExportRequest first = req;
        first.format = CodeExportFormat::C;
        first.cStyle = CodeExportCStyle::Compilable;
        first.outputPath = outPath;
        CHECK(svc.request(std::move(first)), "worker accepts injected failing export");
        CodeExportResult failed;
        bool haveFailure = false;
        const auto failureDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < failureDeadline && !haveFailure) {
            haveFailure = svc.tryTakeResult(failed);
            if (!haveFailure) std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        CHECK(haveFailure && !failed.success &&
              failed.message.find("injected decoder-factory failure") != std::string::npos,
              "worker publishes decoder-factory exceptions as failed results");

        CodeExportRequest second = req;
        second.format = CodeExportFormat::C;
        second.cStyle = CodeExportCStyle::Compilable;
        second.outputPath = outPath;
        CHECK(svc.request(std::move(second)), "worker remains usable after a failed factory call");
        CodeExportResult recovered;
        bool haveRecovery = false;
        const auto recoveryDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < recoveryDeadline && !haveRecovery) {
            haveRecovery = svc.tryTakeResult(recovered);
            if (!haveRecovery) std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        CHECK(haveRecovery && recovered.success,
              "worker completes a later export after the injected exception");
        svc.cancelAndWaitIdle();
    }

    // In-flight cancellation is cooperative and leaves an existing destination
    // byte-for-byte intact. A gated private decoder makes the cancellation window
    // deterministic, then release lets the worker observe its cancellation token.
    {
        { std::ofstream keep(cancelPath, std::ios::binary | std::ios::trunc); keep << "KEEP\n"; }
        auto entered = std::make_shared<std::atomic<bool>>(false);
        auto release = std::make_shared<std::atomic<bool>>(false);
        CodeExportService svc([entered, release](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            return std::make_unique<GateExportDisasm>(entered, release);
        });
        CodeExportRequest c = req;
        c.format = CodeExportFormat::C; c.cStyle = CodeExportCStyle::Compilable;
        c.outputPath = cancelPath;
        CHECK(svc.request(std::move(c)), "cancellation service accepts request");
        const auto enterDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!entered->load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < enterDeadline)
            std::this_thread::yield();
        CHECK(entered->load(std::memory_order_acquire), "export is demonstrably in flight before cancellation");
        svc.cancel();
        release->store(true, std::memory_order_release);

        CodeExportResult result;
        bool have = false;
        const auto resultDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < resultDeadline && !have) {
            have = svc.tryTakeResult(result);
            if (!have) std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        CHECK(have && result.cancelled && !result.imageInvalidated && !result.success,
              "in-flight cancellation returns an explicit cancelled result");
        CHECK(slurp(cancelPath) == "KEEP\n", "cancelled export leaves existing destination unchanged");
        bool tempLeft = false;
        for (const auto& e : fs::directory_iterator("."))
            if (e.path().filename().string().find("ds_code_export_cancelled.c.disasmstudio-") == 0)
                tempLeft = true;
        CHECK(!tempLeft, "cancelled export removes its temporary output");
        svc.cancelAndWaitIdle();
    }

    // The export service freezes the complete model before returning. An owner
    // may patch/remap/destroy the source while a worker retains its original view.
    {
        const std::string snapshotPath = "ds_code_export_snapshot.asm";
        auto source = std::make_unique<BinaryFile>();
        CHECK(source->loadRaw(imagePath, 0x1000), "load owned export image");
        CodeExportRequest request = req;
        request.binary = source.get();
        request.format = CodeExportFormat::Asm;
        request.outputPath = snapshotPath;
        ExportStubDisasm directDecoder;
        std::ostringstream expected;
        CHECK(GenerateCodeExport(request, directDecoder, expected).success, "generate expected snapshot export");
        auto entered = std::make_shared<std::atomic<bool>>(false);
        auto release = std::make_shared<std::atomic<bool>>(false);
        CodeExportService service([entered, release](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            return std::make_unique<GateExportDisasm>(entered, release);
        });
        CHECK(service.request(std::move(request)), "accept owned export request");
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!entered->load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(entered->load(), "export is gated with pointers into its captured image");
        const uint8_t changed = 0x03;
        CHECK(source->writeImage(0x1000, &changed, 1) == 1, "patch original during export");
        CHECK(source->remapRaw(0x5000, 0x5000, true, {}), "remap original during export");
        source->clear(); source.reset();
        release->store(true, std::memory_order_release);
        CodeExportResult result;
        CHECK(awaitExport(service, result) && result.success && !result.imageInvalidated,
              "export completes from owned snapshot after source destruction");
        CHECK(slurp(snapshotPath) == expected.str(), "export retains exact captured bytes and mapping metadata");
        service.cancelAndWaitIdle();
        std::remove(snapshotPath.c_str());
    }

    // A document transition retires publications immediately without joining a
    // worker blocked in decoding. The old completion must not own the next UI.
    {
        const std::string retiredPath = "ds_code_export_retired.asm";
        { std::ofstream keep(retiredPath, std::ios::binary | std::ios::trunc); keep << "KEEP\n"; }
        auto entered = std::make_shared<std::atomic<bool>>(false);
        auto release = std::make_shared<std::atomic<bool>>(false);
        CodeExportService service([entered, release](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            return std::make_unique<GateExportDisasm>(entered, release);
        });
        CodeExportRequest request = req;
        request.outputPath = retiredPath;
        CHECK(service.request(request), "accept document-retirement export");
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!entered->load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(entered->load(), "retirement export is blocked inside its decoder");
        service.cancelPending();
        CodeExportResult result;
        CHECK(service.pending() && !service.tryTakeResult(result),
              "nonblocking retirement returns while the worker remains gated");
        release->store(true, std::memory_order_release);
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (service.pending() && std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
        CHECK(!service.pending() && !service.tryTakeResult(result) && slurp(retiredPath) == "KEEP\n",
              "retired export publishes no late result and preserves its destination");
        CHECK(service.request(std::move(request)) && awaitExport(service, result) && result.success,
              "retired service accepts and publishes a later generation normally");
        service.cancelAndWaitIdle();
        std::remove(retiredPath.c_str());
    }

    // A destination directory is never an export file, even when empty. The
    // previous commit path moved it aside and silently replaced it with text.
    {
        const std::string directoryPath = "ds_code_export_directory_" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        CHECK(fs::create_directory(directoryPath), "create directory destination fixture");
        CodeExportService svc([](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            return std::make_unique<ExportStubDisasm>();
        });
        CodeExportRequest request = req;
        request.outputPath = directoryPath;
        CHECK(svc.request(std::move(request)), "worker accepts directory-path validation request");
        CodeExportResult result;
        CHECK(awaitExport(svc, result) && !result.success,
              "export refuses to replace an existing directory");
        CHECK(fs::is_directory(directoryPath), "rejected directory remains in place");
        svc.cancelAndWaitIdle();
        fs::remove(directoryPath);
    }

    // Document services may export the same path concurrently. Keep the first
    // writer paused with its stream open while the second finishes: each must
    // own its scratch, and the final destination must contain one whole export.
    {
        const std::string sharedPath = "ds_code_export_shared_" +
            std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".asm";
        const std::string oldTemp = sharedPath + ".disasmstudio-tmp-1";
        const std::string oldBackup = sharedPath + ".disasmstudio-backup-1";
        { std::ofstream file(sharedPath); file << "ORIGINAL"; }
        { std::ofstream file(oldTemp); file << "UNRELATED TEMP"; }
        { std::ofstream file(oldBackup); file << "UNRELATED BACKUP"; }
        auto entered = std::make_shared<std::atomic<bool>>(false);
        auto release = std::make_shared<std::atomic<bool>>(false);
        CodeExportService first([entered, release](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            return std::make_unique<GateExportDisasm>(entered, release);
        });
        CodeExportService second([](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            return std::make_unique<ExportStubDisasm>();
        });
        CodeExportRequest a = req;
        a.outputPath = sharedPath;
        a.sourceName = "first concurrent export";
        CodeExportRequest b = a;
        b.sourceName = "second concurrent export";
        CHECK(first.request(std::move(a)), "first document starts its export");
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!entered->load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(entered->load(std::memory_order_acquire), "first document holds an open export stream");
        CHECK(second.request(std::move(b)), "second document starts the same destination export");
        CodeExportResult secondResult;
        const bool secondDone = awaitExport(second, secondResult);
        CHECK(secondDone && secondResult.success,
              "second document completes while the first export is paused");
        CHECK(slurp(sharedPath).find("second concurrent export") != std::string::npos,
              "second document installs its complete output");
        release->store(true, std::memory_order_release);
        CodeExportResult firstResult;
        CHECK(awaitExport(first, firstResult) && firstResult.success,
              "first document retains its scratch and completes afterward");
        CHECK(slurp(sharedPath).find("first concurrent export") != std::string::npos &&
              slurp(sharedPath).find("second concurrent export") == std::string::npos,
              "last completed export replaces the destination without mixed output");
        CHECK(slurp(oldTemp) == "UNRELATED TEMP" && slurp(oldBackup) == "UNRELATED BACKUP",
              "export never removes or truncates a pre-existing scratch-shaped file");
        first.cancelAndWaitIdle();
        second.cancelAndWaitIdle();
        fs::remove(sharedPath);
        fs::remove(oldTemp);
        fs::remove(oldBackup);
    }

    // Stealth Mode `hideToolSignatures` omits DisasmStudio branding across ASM,
    // compilable C, readable pseudo-C, and Python pseudocode exports.
    {
        ExportStubDisasm stub;
        CodeExportFunction fn;
        fn.address = 0x1000;
        fn.size = 4;
        fn.name = "stealth_sample";

        auto runExport = [&](CodeExportFormat fmt, CodeExportCStyle style, bool hide) {
            CodeExportRequest r;
            r.binary = &bin;
            r.arch = Arch::X64;
            r.format = fmt;
            r.cStyle = style;
            r.sourceName = "target.exe";
            r.functions = { fn };
            r.hideToolSignatures = hide;
            std::ostringstream oss;
            const auto res = GenerateCodeExport(r, stub, oss);
            CHECK(res.success, "hideToolSignatures export succeeds");
            return oss.str();
        };

        CHECK(runExport(CodeExportFormat::Asm, CodeExportCStyle::Readable, false).find("DisasmStudio") != std::string::npos,
              "default ASM export includes DisasmStudio header");
        CHECK(runExport(CodeExportFormat::Asm, CodeExportCStyle::Readable, true).find("DisasmStudio") == std::string::npos,
              "stealth ASM export omits DisasmStudio signature");
        CHECK(runExport(CodeExportFormat::C, CodeExportCStyle::Compilable, true).find("DisasmStudio") == std::string::npos,
              "stealth compilable C export omits DisasmStudio signature");
        CHECK(runExport(CodeExportFormat::C, CodeExportCStyle::Readable, true).find("DisasmStudio") == std::string::npos,
              "stealth readable pseudo-C export omits DisasmStudio signature");
        CHECK(runExport(CodeExportFormat::C, CodeExportCStyle::Python, true).find("DisasmStudio") == std::string::npos,
              "stealth Python pseudocode export omits DisasmStudio signature");
    }

#ifdef _WIN32
    const std::string compile = "cl /nologo /TC /c \"" + outPath + "\" /Fo\"" + objPath +
                                "\" >\"" + logPath + "\" 2>&1";
#else
    const std::string compile = "cc -std=c11 -c \"" + outPath + "\" -o \"" + objPath +
                                "\" >\"" + logPath + "\" 2>&1";
#endif
    const int compileRc = std::system(compile.c_str());
    if (compileRc != 0) std::fprintf(stderr, "Generated-C compiler output:\n%s\n", slurp(logPath).c_str());
    CHECK(compileRc == 0, "self-contained compilable export compiles as C");

    std::remove(imagePath.c_str());
    std::remove(outPath.c_str());
    std::remove(cancelPath.c_str());
    std::remove(reportPath.c_str());
    std::remove(reportCancelPath.c_str());
    std::remove(objPath.c_str());
    std::remove(logPath.c_str());
    if (!g_fail) std::printf("code_export_test: all checks passed\n");
    else std::printf("code_export_test: %d FAILED\n", g_fail);
    return g_fail ? 1 : 0;
}
