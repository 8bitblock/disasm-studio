// Export original JavaScript, actual production Python pseudocode, and source
// maps from a source/package, including installed apps. Never executes app code.
// Build with JavaScriptPackage.cpp, JavaScriptSource.cpp and Json.cpp.
#include "Core/JavaScriptPackage.h"
#include "Core/JavaScriptSource.h"
#include "Core/CodeBeautifier.h"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace fs = std::filesystem;

static fs::path fromUtf8(std::string_view value) {
    return fs::path(std::u8string_view(reinterpret_cast<const char8_t*>(value.data()), value.size()));
}

static std::string utf8(const fs::path& path) {
    const auto value = path.u8string();
    return std::string(reinterpret_cast<const char*>(value.data()), value.size());
}

static std::string quoted(const std::string& value) {
    std::string result = "\"";
    const char* hex = "0123456789abcdef";
    for (unsigned char ch : value) {
        if (ch == '"' || ch == '\\') { result += '\\'; result += char(ch); }
        else if (ch < 32) {
            result += "\\u00";
            result += hex[ch >> 4]; result += hex[ch & 15];
        } else result += char(ch);
    }
    return result + "\"";
}

static void write(const fs::path& path, const std::string& text) {
    fs::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!stream || !stream.write(text.data(), static_cast<std::streamsize>(text.size())))
        throw std::runtime_error("Could not write " + utf8(path));
}

static fs::path relativePath(const std::string& name) {
    const fs::path path = fromUtf8(name);
    if (path.empty() || path.is_absolute() || path.has_root_name())
        throw std::runtime_error("Invalid package-relative export path");
    for (const auto& part : path)
        if (part == "." || part == "..") throw std::runtime_error("Unsafe export path");
    return path;
}

static std::string numbers(const std::vector<uint32_t>& values) {
    std::string text = "[";
    for (size_t i = 0; i < values.size(); ++i) { if (i) text += ','; text += std::to_string(values[i]); }
    return text + ']';
}

static std::string diagnostics(const ds::JavaScriptSourceResult& result) {
    std::string text = "[";
    for (size_t i = 0; i < result.diagnostics.size(); ++i) {
        if (i) text += ',';
        text += "{\"line\":" + std::to_string(result.diagnostics[i].sourceLine) +
            ",\"message\":" + quoted(result.diagnostics[i].message) + '}';
    }
    return text + ']';
}

static std::string functions(const ds::JavaScriptSourceResult& result,
                             const ds::CodeFormatResult& source, const ds::CodeFormatResult& python) {
    std::vector<size_t> starts{0};
    for (size_t i = 0; i < result.pythonText.size(); ++i)
        if (result.pythonText[i] == '\n') starts.push_back(i + 1);
    std::string text = "[";
    for (size_t i = 0; i < result.functions.size(); ++i) {
        const auto& function = result.functions[i];
        if (i) text += ',';
        text += "{\"name\":" + quoted(function.name) + ",\"line\":" + std::to_string(function.sourceLine) +
            ",\"endLine\":" + std::to_string(function.endLine) +
            ",\"startByte\":" + std::to_string(function.startByte) + ",\"endByte\":" + std::to_string(function.endByte) +
            ",\"pythonLine\":" + std::to_string(function.pythonLine) + ",\"pythonEndLine\":" + std::to_string(function.pythonEndLine);
        if (source.complete) {
            text += ",\"formattedSourceStartByte\":" + std::to_string(ds::CodeFormatOutputOffset(source, function.startByte)) +
                ",\"formattedSourceEndByte\":" + std::to_string(ds::CodeFormatOutputOffset(source, function.endByte));
        }
        if (python.complete && function.pythonLine && function.pythonLine <= starts.size() && function.pythonEndLine < starts.size()) {
            text += ",\"formattedPythonStartByte\":" + std::to_string(ds::CodeFormatOutputOffset(python, starts[function.pythonLine - 1])) +
                ",\"formattedPythonEndByte\":" + std::to_string(ds::CodeFormatOutputOffset(python, starts[function.pythonEndLine]));
        }
        text += '}';
    }
    return text + ']';
}

int main(int argc, char** argv) {
    if (argc < 3 || argc > 4) {
        std::cerr << "Usage: javascript_demo <source-file-or-package> <output-directory> [entry]\n";
        return 2;
    }
    try {
        const auto package = ds::LoadSourcePackage(argv[1]);
        if (!package.ok()) throw std::runtime_error(package.error);
        const fs::path output = fs::absolute(fromUtf8(argv[2]));
        const std::string selected = argc == 4 ? argv[3] : "";
        std::string report = "{\n  \"package\": " + quoted(package.name) +
            ",\n  \"source\": " + quoted(package.path) +
            ",\n  \"entry\": " + quoted(package.entryPath) + ",\n  \"files\": [\n";
        size_t count = 0;
        for (size_t index = 0; index < package.entries.size(); ++index) {
            const auto& entry = package.entries[index];
            if (entry.kind != ds::SourceEntryKind::JavaScript || !entry.readable ||
                (!selected.empty() && entry.path != selected)) continue;
            const auto original = ds::ReadSourceEntry(package, index);
            if (!original.ok()) throw std::runtime_error(entry.path + ": " + original.error);
            const auto translated = ds::TranslateJavaScriptToPython(original.text);
            ds::JavaScriptSourceOptions readableOptions;
            readableOptions.pythonStyle = ds::JavaScriptPythonStyle::Readable;
            const auto readable = ds::TranslateJavaScriptToPython(original.text, readableOptions);
            const auto formattedSource = ds::BeautifyJavaScript(original.text);
            const auto formattedPython = ds::BeautifyPseudocode(translated.pythonText, ds::CodeFormatLanguage::Python);
            const auto formattedReadable = ds::BeautifyPseudocode(readable.pythonText, ds::CodeFormatLanguage::Python);
            const size_t lines = static_cast<size_t>(std::count(
                translated.pythonText.begin(), translated.pythonText.end(), '\n'));
            if (translated.lineSource.size() != lines)
                throw std::runtime_error(entry.path + ": Python source-map length differs");
            for (uint32_t line : translated.lineSource)
                if (line > translated.sourceLineCount)
                    throw std::runtime_error(entry.path + ": source-map line out of range");
            if (!translated.lineSourceByte.empty() && translated.lineSourceByte.size() != lines)
                throw std::runtime_error(entry.path + ": Python byte-map length differs");
            for (uint32_t byte : translated.lineSourceByte)
                if (byte > original.text.size())
                    throw std::runtime_error(entry.path + ": source-map byte out of range");
            const auto relative = relativePath(entry.path);
            const auto originalPath = fs::path("original") / relative;
            const auto pythonPath = fs::path("python") / fromUtf8(entry.path + ".py");
            const auto formattedSourcePath = fs::path("formatted/original") / relative;
            const auto formattedPythonPath = fs::path("formatted/python") / fromUtf8(entry.path + ".py");
            const auto readablePath = fs::path("readable/python") / fromUtf8(entry.path + ".py");
            const auto formattedReadablePath = fs::path("formatted/readable") / fromUtf8(entry.path + ".py");
            write(output / originalPath, original.text);
            write(output / pythonPath, translated.pythonText);
            write(output / formattedSourcePath, formattedSource.complete ? formattedSource.text : original.text);
            write(output / formattedPythonPath, formattedPython.complete ? formattedPython.text : translated.pythonText);
            write(output / readablePath, readable.pythonText);
            write(output / formattedReadablePath, formattedReadable.complete ? formattedReadable.text : readable.pythonText);
            if (count++) report += ",\n";
            report += "    {\"path\": " + quoted(entry.path) + ", \"original\": " + quoted(utf8(originalPath)) +
                ", \"python\": " + quoted(utf8(pythonPath)) + ", \"complete\": " +
                (translated.complete ? "true" : "false") + ", \"engine\": " + quoted(translated.engine) +
                ", \"sourceBytes\": " + std::to_string(original.text.size()) +
                ", \"syntaxNodeCount\": " + std::to_string(translated.syntaxNodeCount) +
                ", \"unsupportedSyntaxNodes\": " + std::to_string(translated.unsupportedSyntaxNodes) +
                ", \"formattedOriginal\": " + quoted(utf8(formattedSourcePath)) +
                ", \"formattedPython\": " + quoted(utf8(formattedPythonPath)) +
                ", \"sourceFormatComplete\": " + (formattedSource.complete ? "true" : "false") +
                ", \"pythonFormatComplete\": " + (formattedPython.complete ? "true" : "false") +
                ", \"sourceFormatDiagnostic\": " + quoted(formattedSource.diagnostic) +
                ", \"pythonFormatDiagnostic\": " + quoted(formattedPython.diagnostic) +
                ", \"sourceLines\": " +
                std::to_string(translated.sourceLineCount) + ", \"lineSource\": [";
            for (size_t i = 0; i < translated.lineSource.size(); ++i) {
                if (i) report += ',';
                report += std::to_string(translated.lineSource[i]);
            }
            report += "], \"lineSourceByte\": [";
            for (size_t i = 0; i < translated.lineSourceByte.size(); ++i) {
                if (i) report += ',';
                report += std::to_string(translated.lineSourceByte[i]);
            }
            report += "], \"functions\": " + functions(translated, formattedSource, formattedPython) +
                ", \"diagnostics\": " + diagnostics(translated) +
                ", \"readablePython\": " + quoted(utf8(readablePath)) +
                ", \"formattedReadablePython\": " + quoted(utf8(formattedReadablePath)) +
                ", \"readableComplete\": " + (readable.complete ? "true" : "false") +
                ", \"readableEngine\": " + quoted(readable.engine) +
                ", \"readableUnsupportedSyntaxNodes\": " + std::to_string(readable.unsupportedSyntaxNodes) +
                ", \"readableFormatComplete\": " + (formattedReadable.complete ? "true" : "false") +
                ", \"readableFormatDiagnostic\": " + quoted(formattedReadable.diagnostic) +
                ", \"readableLineSource\": " + numbers(readable.lineSource) +
                ", \"readableLineSourceByte\": " + numbers(readable.lineSourceByte) +
                ", \"readableFunctions\": " + functions(readable, formattedSource, formattedReadable) +
                ", \"readableDiagnostics\": " + diagnostics(readable) + ", \"readablePresentationNotes\": [";
            for (size_t i = 0; i < readable.presentationNotes.size(); ++i) {
                if (i) report += ',';
                report += quoted(readable.presentationNotes[i]);
            }
            report += "]}";
            std::cout << entry.path << ": " << lines << " Python lines, " << translated.functions.size()
                      << " functions, " << translated.diagnostics.size() << " notices\n";
        }
        if (!count) throw std::runtime_error("No matching readable JavaScript entry");
        report += "\n  ]\n}\n";
        write(output / "report.json", report);
        std::cout << "Saved " << count << " source comparisons to " << utf8(output) << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "javascript_demo: " << error.what() << '\n';
        return 1;
    }
}
