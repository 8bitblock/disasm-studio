// Real-PE demonstration: no source text, PDB locals, mock instructions or
// hand-authored pseudo-C are supplied to the production decompiler pipeline.
#include "Core/AnalysisJobs.h"
#include "Core/BinaryFile.h"
#include "Disasm/ZydisDisassembler.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <unordered_set>

static std::string quote(const std::string& s) {
    std::string out = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { out += '\\'; out += c; }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 32) throw std::runtime_error("Unexpected control character in output");
        else out += c;
    }
    return out + '"';
}

static std::string hex(uint64_t value) {
    std::ostringstream out;
    out << "0x" << std::hex << std::uppercase << value;
    return out.str();
}

static void write(const std::filesystem::path& file, const std::string& text) {
    std::ofstream out(file, std::ios::binary);
    out << text;
    if (!out) throw std::runtime_error("Could not write output");
}

int main(int argc, char** argv) try {
    if (argc != 3) throw std::runtime_error("usage: decompiler_real_cpp_demo.exe input.exe output-directory");
    ds::BinaryFile binary;
    if (!binary.load(argv[1])) throw std::runtime_error(binary.loadErrorText());
    if (binary.format() != ds::BinFormat::PE32Plus) throw std::runtime_error("Expected x64 PE fixture");
    const std::filesystem::path output = argv[2];
    std::filesystem::create_directories(output);
    ds::DecoderConfig decoder{};
    decoder.arch = ds::Arch::X64;
    ds::ZydisDisassembler dis(decoder);
    if (!dis.ready()) throw std::runtime_error(std::string(dis.errorMessage()));
    ds::DecompileNameMap names;
    std::vector<ds::BinaryFile::Export> exports;
    for (const auto& symbol : binary.exports()) {
        if (symbol.forwarded || !symbol.mapped || !symbol.isCode || symbol.name.empty()) continue;
        names[symbol.va] = symbol.name;
        exports.push_back(symbol);
    }
    std::sort(exports.begin(), exports.end(), [](const auto& a, const auto& b) { return a.va < b.va; });
    const std::unordered_set<std::string> expected = {
        "message_literal", "square", "sum_squares", "count_spaces", "build_greeting"
    };
    std::ostringstream report;
    report << "{\n  \"pipeline\": \"BinaryFile -> Zydis -> DecompileRegion -> DecompileToPython\",\n"
           << "  \"nameSource\": \"PE exports only; no PDB or original local names\",\n"
           << "  \"functions\": [\n";
    size_t count = 0;
    for (size_t i = 0; i < exports.size(); ++i) {
        const auto& symbol = exports[i];
        if (!expected.count(symbol.name)) continue;
        uint64_t end = symbol.va;
        std::string extentSource;
        for (const auto& runtime : binary.runtimeFunctions()) {
            if (runtime.rangeValid && runtime.beginVA == symbol.va) {
                end = runtime.endVA;
                extentSource = "PE exception-directory function extent";
                break;
            }
        }
        size_t available = 0;
        const uint8_t* bytes = binary.ptrFromVA(symbol.va, available);
        if (!bytes) throw std::runtime_error("Unmapped export");
        if (end == symbol.va) {
            // Only accept a branchless leaf when no x64 unwind entry exists.
            // Stop at its actual decoded RET, bounded by the next export.
            size_t cap = std::min<size_t>(available, 256);
            if (i + 1 < exports.size()) cap = std::min<uint64_t>(cap, exports[i + 1].va - symbol.va);
            size_t offset = 0;
            while (offset < cap) {
                ds::Instruction instruction;
                if (!dis.decodeOne(bytes + offset, cap - offset, symbol.va + offset, instruction) || !instruction.length)
                    throw std::runtime_error("Could not decode leaf extent");
                offset += instruction.length;
                if (instruction.isRet) { end = symbol.va + offset; break; }
                if (instruction.isBranch) throw std::runtime_error("Missing extent for non-leaf function");
            }
            extentSource = "Branchless leaf decoded through RET";
        }
        if (end <= symbol.va || end - symbol.va > available) throw std::runtime_error("Invalid function extent");
        const auto instructions = dis.disassemble(bytes, size_t(end - symbol.va), symbol.va);
        std::unordered_set<uint64_t> starts;
        std::ostringstream assembly;
        for (const auto& instruction : instructions) {
            starts.insert(instruction.address);
            assembly << hex(instruction.address) << "  " << instruction.bytes << "  "
                     << instruction.mnemonic << " " << instruction.operands << '\n';
        }
        const auto c = ds::DecompileRegion(binary, dis, decoder, symbol.va, end, &names);
        const auto python = ds::DecompileToPython(c);
        const size_t lines = std::count(python.text.begin(), python.text.end(), '\n');
        if (python.lineVA.size() != lines || python.lineOrigins.size() != lines)
            throw std::runtime_error("Python source map is not parallel");
        for (const auto& origin : python.lineOrigins)
            if (origin.valid && !starts.count(origin.va)) throw std::runtime_error("Invalid instruction origin");
        write(output / (symbol.name + ".py"), python.text);
        write(output / (symbol.name + ".pseudo.c"), c.text);
        write(output / (symbol.name + ".asm"), assembly.str());
        if (count++) report << ",\n";
        report << "    {\"name\": " << quote(symbol.name) << ", \"start\": " << quote(hex(symbol.va))
               << ", \"end\": " << quote(hex(end)) << ", \"extentSource\": " << quote(extentSource)
               << ", \"instructions\": " << instructions.size() << ", \"complete\": "
               << (python.complete ? "true" : "false") << ", \"incompleteReason\": " << quote(python.incompleteReason)
               << ", \"python\": " << quote(python.text) << ", \"pseudoC\": " << quote(c.text)
               << ", \"sourceMap\": [";
        for (size_t line = 0; line < python.lineOrigins.size(); ++line) {
            if (line) report << ',';
            const auto& origin = python.lineOrigins[line];
            report << (origin.valid ? quote(hex(origin.va)) : "null");
        }
        report << "]}";
        std::cout << symbol.name << ": " << instructions.size() << " native instructions -> "
                  << lines << " Python lines; CFG " << (python.complete ? "complete" : "incomplete") << '\n';
    }
    if (count != expected.size()) throw std::runtime_error("Expected all five exported sample functions");
    report << "\n  ]\n}\n";
    write(output / "report.json", report.str());
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
