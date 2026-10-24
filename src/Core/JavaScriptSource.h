#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace ds {

enum class JavaScriptPythonStyle { Detailed, Readable };

struct JavaScriptSourceOptions {
    JavaScriptPythonStyle pythonStyle = JavaScriptPythonStyle::Detailed;
    size_t maxSourceBytes = 16 * 1024 * 1024;
    size_t maxTokens = 4000000; // Native syntax-node budget for bundled source.
    size_t maxOutputLines = 1000000;
    size_t maxNesting = 512;
    size_t maxOutputBytes = 64 * 1024 * 1024;
    std::function<bool()> cancelled;
};

struct JavaScriptSourceFunction {
    std::string name;
    uint32_t sourceLine = 0;
    uint32_t endLine = 0;
    uint32_t startByte = 0, endByte = 0; // Exact UTF-8 source range, end exclusive.
    uint32_t pythonLine = 0, pythonEndLine = 0; // 1-based generated range.
};

struct JavaScriptSourceDiagnostic {
    uint32_t sourceLine = 0;
    std::string message;
};

// This is a bounded display translation, never an evaluator. The original
// JavaScript remains authoritative. Detailed uses explicit js_* helpers for
// operations whose coercion, truthiness, or runtime behavior differs from Python.
// Readable approximates common operations; presentationNotes describe that scope.
struct JavaScriptSourceResult {
    JavaScriptPythonStyle pythonStyle = JavaScriptPythonStyle::Detailed;
    std::vector<std::string> presentationNotes;
    std::string pythonText;
    std::vector<uint32_t> lineSource; // 1-based original line; 0 = synthetic.
    std::vector<uint32_t> lineSourceByte; // UTF-8 byte offset; valid when lineSource != 0.
    std::vector<JavaScriptSourceFunction> functions;
    std::vector<JavaScriptSourceDiagnostic> diagnostics;
    bool complete = true; // Full syntactic coverage, not executable Python equivalence.
    uint32_t sourceLineCount = 0;
    std::string engine = "source-subset";
    uint64_t syntaxNodeCount = 0;
    uint64_t unsupportedSyntaxNodes = 0;
};

JavaScriptSourceResult TranslateJavaScriptToPython(
    std::string_view source, const JavaScriptSourceOptions& options = {});

} // namespace ds
