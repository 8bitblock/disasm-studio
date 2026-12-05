#include "SourcesTab.h"
#include "../App.h"
#include "../Core/AnalysisJobs.h"
#include "../Core/XrefIndex.h"
#include "../Core/CodeBeautifier.h"
#include "../Core/CodeSyntaxHighlight.h"
#include "../Core/OwnedTask.h"
#include "../Ui/CodeText.h"
#include "../Ui/Fonts.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "imgui.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cfloat>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <limits>
#include <mutex>
#include <optional>
#include <system_error>
#include <thread>

namespace ds {
namespace {
constexpr size_t noEntry = std::numeric_limits<size_t>::max();
constexpr size_t rowsPerPage = 65536;
constexpr size_t hexRowBytes = 16;
struct SourceRow { uint32_t start = 0, line = 1; uint16_t length = 0; bool continuation = false; };
// Wrapping happens on the worker, at UTF-8 boundaries. A minified bundle never
// submits a multi-megabyte text item to ImGui each frame.
std::vector<SourceRow> sourceRows(const std::string& text, const SourceCancel& cancelled, bool javaScript = false) {
    std::vector<SourceRow> rows;
    size_t pos = 0;
    uint32_t line = 1;
    while (pos < text.size()) {
        if (cancelled()) return {};
        size_t end = pos, newlineBytes = 0;
        while (end < text.size()) {
            if ((end & 4095) == 0 && cancelled()) return {};
            if (text[end] == '\r' || text[end] == '\n') {
                newlineBytes = text[end] == '\r' && end + 1 < text.size() && text[end + 1] == '\n' ? 2 : 1;
                break;
            }
            // ECMAScript also recognizes these UTF-8 line separators.
            if (javaScript && end + 2 < text.size() && static_cast<unsigned char>(text[end]) == 0xe2 &&
                static_cast<unsigned char>(text[end + 1]) == 0x80 &&
                (static_cast<unsigned char>(text[end + 2]) == 0xa8 || static_cast<unsigned char>(text[end + 2]) == 0xa9)) {
                newlineBytes = 3;
                break;
            }
            ++end;
        }
        const size_t visibleEnd = end;
        bool continuation = false;
        do {
            if ((rows.size() & 1023) == 0 && cancelled()) return {};
            size_t next = (std::min)(visibleEnd, pos + 240);
            while (next > pos && next < visibleEnd && (static_cast<unsigned char>(text[next]) & 0xc0) == 0x80) --next;
            if (next <= pos && visibleEnd > pos) next = (std::min)(visibleEnd, pos + 240);
            rows.push_back({static_cast<uint32_t>(pos), line, static_cast<uint16_t>(next - pos), continuation});
            pos = next;
            continuation = true;
        } while (pos < visibleEnd);
        pos = end + newlineBytes;
        ++line;
    }
    if (rows.empty()) rows.push_back({0, 1, 0, false});
    return rows;
}
size_t rowAtOffset(const std::vector<SourceRow>& rows, size_t offset) {
    const auto row = std::upper_bound(rows.begin(), rows.end(), offset,
        [](size_t p, const SourceRow& r) { return p < r.start; });
    return row == rows.begin() ? 0 : static_cast<size_t>(row - rows.begin() - 1);
}
size_t rowAtLine(const std::vector<SourceRow>& rows, uint32_t line) {
    const auto row = std::lower_bound(rows.begin(), rows.end(), line,
        [](const SourceRow& r, uint32_t l) { return r.line < l; });
    return row == rows.end() ? rows.size() - 1 : static_cast<size_t>(row - rows.begin());
}
std::string lowerAscii(std::string text) {
    for (char& c : text) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return text;
}
bool nativeImageFormat(const std::string& format) {
    return format.rfind("Windows PE", 0) == 0 || format == "ELF image" || format.rfind("Mach-O", 0) == 0;
}
std::string byteCount(uint64_t bytes) {
    char text[48];
    if (bytes < 1024) std::snprintf(text, sizeof(text), "%llu B", static_cast<unsigned long long>(bytes));
    else if (bytes < 1024ull * 1024) std::snprintf(text, sizeof(text), "%.1f KiB", static_cast<double>(bytes) / 1024.0);
    else std::snprintf(text, sizeof(text), "%.1f MiB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    return text;
}
// Lexical colouring only; TypeScript and JSON share JavaScript's token rules.
bool lexicalKind(SourceEntryKind kind) {
    return kind == SourceEntryKind::JavaScript || kind == SourceEntryKind::TypeScript || kind == SourceEntryKind::Json;
}
bool parseHexBytes(const char* input, std::string& out) {
    out.clear();
    std::string digits;
    for (const char* p = input; *p; ++p) {
        if (*p == ' ' || *p == ',') continue;
        if (!std::isxdigit(static_cast<unsigned char>(*p))) return false;
        digits.push_back(*p);
    }
    if (digits.empty() || digits.size() % 2) return false;
    for (size_t i = 0; i < digits.size(); i += 2)
        out.push_back(static_cast<char>(std::strtoul(digits.substr(i, 2).c_str(), nullptr, 16)));
    return true;
}

// Literal markers for Electron's privileged surface. Hits are text evidence
// only; whether a setting is effective still needs reading the matched code.
struct ElectronPattern { const char* needle; const char* note; };
constexpr ElectronPattern kElectronPatterns[] = {
    {"ipcMain.handle", "Main-process IPC handlers; the channel name follows"},
    {"ipcMain.on", "Main-process IPC listeners"},
    {"ipcRenderer.invoke", "Renderer/preload IPC requests"},
    {"ipcRenderer.send", "Renderer/preload IPC messages"},
    {"contextBridge.exposeInMainWorld", "APIs exposed to web content"},
    {"webPreferences", "BrowserWindow/WebContents security options"},
    {"nodeIntegration", "Node.js access in renderers"},
    {"contextIsolation", "Preload/page isolation"},
    {"sandbox", "Renderer sandbox setting"},
    {"webSecurity", "Same-origin policy setting"},
    {"preload", "Preload scripts"},
    {"@electron/remote", "Remote module"},
    {"enableRemoteModule", "Legacy remote module"},
    {"shell.openExternal", "Opens URLs or files with the OS"},
    {"child_process", "Process creation"},
    {"loadURL", "Loaded pages and URLs"},
    {"protocol.register", "Custom protocol handlers"},
    {"setPermissionRequestHandler", "Permission policy"},
    {"autoUpdater", "Update mechanism"},
    {"safeStorage", "OS-backed secret encryption"},
    {"eval(", "Dynamic code evaluation"},
    {"new Function(", "Dynamic code construction"},
    {"https://", "Remote URLs"},
    {"http://", "Plain-HTTP URLs"},
};
const char* patternNote(const std::string& needle) {
    for (const auto& pattern : kElectronPatterns) if (needle == pattern.needle) return pattern.note;
    return nullptr;
}
constexpr std::array<const char*, 7> kKindFilters = {
    "All files", "Scripts (JS/TS)", "JSON", "HTML / CSS", "Text", "Other / binary", "Unpacked sidecars"};
bool matchesKind(const SourceEntry& entry, int filter) {
    switch (filter) {
    case 1: return entry.kind == SourceEntryKind::JavaScript || entry.kind == SourceEntryKind::TypeScript;
    case 2: return entry.kind == SourceEntryKind::Json;
    case 3: return entry.kind == SourceEntryKind::Html || entry.kind == SourceEntryKind::Css;
    case 4: return entry.kind == SourceEntryKind::Text;
    case 5: return entry.kind == SourceEntryKind::Other;
    case 6: return entry.unpacked;
    default: return true;
    }
}
constexpr std::array<SourceTextEncoding, 6> kEncodings = {
    SourceTextEncoding::Auto, SourceTextEncoding::Utf8, SourceTextEncoding::Utf16Le,
    SourceTextEncoding::Utf16Be, SourceTextEncoding::Windows1252, SourceTextEncoding::Bytes};

// Identifier characters for JavaScript and Python tokens; non-ASCII UTF-8 bytes
// are accepted so Unicode identifiers stay whole.
bool identChar(unsigned char c) { return std::isalnum(c) || c == '_' || c == '$' || c >= 0x80; }
bool quoteChar(char c) { return c == '\'' || c == '"' || c == '`'; }
size_t utf8Length(unsigned char c) { return c < 0xc0 ? 1 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4; }
float textWidth(const std::string& text, size_t begin, size_t end) {
    return ImGui::GetFont()->CalcTextSizeA(ImGui::GetFontSize(), FLT_MAX, 0, text.data() + begin, text.data() + end).x;
}
// The displayed byte under x (relative to the row's text origin). Rows hold at
// most 240 bytes, so measuring glyph by glyph is cheap and matches DrawCodeText.
size_t columnAt(const std::string& text, size_t begin, size_t length, float x) {
    const size_t end = (std::min)(text.size(), begin + length);
    float left = 0.0f;
    for (size_t i = begin; i < end;) {
        const size_t next = (std::min)(end, i + utf8Length(static_cast<unsigned char>(text[i])));
        const float right = left + textWidth(text, i, next);
        if (x < right) return i;
        left = right;
        i = next;
    }
    return end;
}
bool wordAt(std::string_view text, size_t at, size_t length) {
    return (at == 0 || !identChar(static_cast<unsigned char>(text[at - 1]))) &&
           (at + length >= text.size() || !identChar(static_cast<unsigned char>(text[at + length])));
}
// Next (or previous) occurrence of needle, whole-word for identifiers, wrapping.
size_t findUse(const std::string& text, const std::string& needle, size_t from, bool forward, bool word) {
    if (needle.empty() || needle.size() > text.size()) return std::string::npos;
    auto matches = [&](size_t at) { return !word || wordAt(text, at, needle.size()); };
    if (forward) {
        for (size_t pass = 0; pass < 2; ++pass) {
            for (size_t at = text.find(needle, pass ? 0 : (std::min)(from, text.size())); at != std::string::npos; at = text.find(needle, at + 1)) {
                if (pass && at >= from) break;
                if (matches(at)) return at;
            }
        }
        return std::string::npos;
    }
    for (size_t pass = 0; pass < 2; ++pass) {
        size_t limit = pass ? text.size() : from;
        while (limit) {
            const size_t at = text.rfind(needle, limit - 1);
            if (at == std::string::npos || (pass && at < from)) break;
            if (matches(at)) return at;
            if (!at) break;
            limit = at;
        }
    }
    return std::string::npos;
}
std::string withoutCrlf(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i)
        if (!(text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n')) out.push_back(text[i]);
    return out;
}
std::string withCrlf(const std::string& text) {
    std::string out;
    out.reserve(text.size() + text.size() / 32);
    for (const char c : text) {
        if (c == '\n') out.push_back('\r');
        out.push_back(c);
    }
    return out;
}
int resizeEditBuffer(ImGuiInputTextCallbackData* data) {
    if (data->EventFlag == ImGuiInputTextFlags_CallbackResize) {
        auto* text = static_cast<std::string*>(data->UserData);
        text->resize(static_cast<size_t>(data->BufTextLen));
        data->Buf = text->data();
    }
    return 0;
}
std::filesystem::path pathFromUtf8(const std::string& text) {
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(text.data()), text.size()));
}
// Places the next control on the current line when it still fits.
void flow(float width) {
    const float right = ImGui::GetItemRectMax().x + ImGui::GetStyle().ItemSpacing.x + width;
    if (right < ImGui::GetWindowPos().x + ImGui::GetWindowContentRegionMax().x) ImGui::SameLine();
}
float buttonWidth(const char* label) {
    return ImGui::CalcTextSize(label, nullptr, true).x + ImGui::GetStyle().FramePadding.x * 2.0f;
}
}

struct SourcesTab::State {
    struct PythonView {
        JavaScriptSourceResult result;
        std::vector<SourceRow> rows, prettyRows;
        CodeFormatResult pretty;
        CodeSyntaxResult colors, prettyColors;
        std::vector<std::pair<uint32_t, uint32_t>> sourceToPython; // source byte, generated line
    };
    struct Document {
        std::string source;
        std::array<PythonView, 2> python;
        std::vector<SourceRow> sourceRows;
        CodeFormatResult prettySource;
        std::vector<SourceRow> prettySourceRows;
        CodeSyntaxResult sourceColors, prettySourceColors;
        bool javaScript = false;
        SourceDecoding decoding;
        std::string notice;   // DescribeSourceDecoding, computed once.
        std::string bytes;    // Stored bytes for the byte view.
        SourceStringsResult strings;
        std::string diskPath; // Confined on-disk file, when one exists.
        bool binary() const { return decoding.encoding == SourceTextEncoding::Bytes; }
    };
    struct Job {
        uint64_t epoch = 0;
        std::string path;
        std::shared_ptr<const SourcePackage> package;
        size_t entry = noEntry;
        SourceTextEncoding encoding = SourceTextEncoding::Auto;
        std::optional<size_t> gotoOffset;
        std::string entryPath; // Reselects by path after a reload.
    };
    struct Result {
        uint64_t epoch = 0;
        std::shared_ptr<const SourcePackage> package;
        std::unique_ptr<Document> document;
        size_t entry = noEntry;
        std::string error;
        std::optional<size_t> gotoOffset;
    };
    struct SearchJob {
        uint64_t epoch = 0;
        std::shared_ptr<const SourcePackage> package;
        std::vector<std::string> needles;
        bool caseSensitive = false;
    };
    struct SearchReady {
        uint64_t epoch = 0;
        SourceSearchResult result;
        std::string error;
    };
    struct PackageStats {
        std::array<size_t, 7> kinds{};
        size_t unpacked = 0, unpackedReadable = 0, links = 0, unreadable = 0;
        uint64_t bytes = 0;
    };
    std::atomic<uint64_t> epoch{0};
    std::mutex mutex;
    std::condition_variable wake;
    std::optional<Job> job;
    std::optional<Result> result;
    std::jthread worker;
    std::shared_ptr<const SourcePackage> package;
    std::unique_ptr<Document> document;
    size_t entry = noEntry;
    std::string error, requestedPath;
    bool busy = false;
    char filter[256]{}, search[256]{}, functionFilter[256]{};
    std::vector<size_t> filtered, filteredFunctions;
    uint32_t selectedLine = 0;
    size_t selectedOffset = 0;
    uint32_t selectedPythonLine = 1;
    size_t selectedPythonOffset = 0, sourcePage = 0, pythonPage = 0;
    bool scrollSource = false, scrollPython = false;
    int view = 2; // Original / Python / Side by side.
    int gotoLine = 1;
    bool findPython = true, gotoPython = true;
    bool beautify = true;
    JavaScriptPythonStyle pythonStyle = JavaScriptPythonStyle::Readable;
    std::string findMessage;
    SourceTextEncoding encoding = SourceTextEncoding::Auto;
    PackageStats stats;
    int kindFilter = 0;
    int navMode = 0;            // Files / Find in files (last rendered).
    bool focusFind = false;
    std::string actionMessage;
    // Byte view.
    int byteMode = 0;           // Hex / Strings.
    size_t hexOffset = 0, hexPage = 0;
    bool scrollHex = false, hexFindBytes = true;
    char hexGoto[32]{}, hexFind[128]{}, stringFilter[128]{};
    std::string hexMessage;
    std::vector<size_t> filteredStrings;
    // Package search worker and its published result.
    std::atomic<uint64_t> searchEpoch{0};
    std::mutex searchMutex;
    std::condition_variable searchWake;
    std::optional<SearchJob> searchJob;
    std::optional<SearchReady> searchReady;
    std::atomic<size_t> searchScanned{0};
    std::jthread searchWorker;
    std::shared_ptr<const SourcePackage> searchPackage;
    std::vector<std::string> searchNeedles;
    std::optional<SourceSearchResult> searchResult;
    std::string searchError;
    bool searchBusy = false, searchCase = false;
    char searchQuery[256]{};
    int searchNeedleFilter = -1;
    std::vector<size_t> searchFiltered;
    size_t selectedHit = noEntry;
    // Token under the cursor: displayed range in the pane it was picked from.
    struct Token {
        std::string text;
        bool python = false, literal = false;
        size_t start = std::string::npos, end = std::string::npos;
    };
    Token token;
    std::string tokenMessage;
    // Native links ("Native code" tab).
    struct NativeDocumentHit {
        NativeStringHit hit;
        uint64_t va = 0;
        bool mapped = false;
        std::string section;
    };
    struct NativeResult {
        std::string needle;
        bool document = false;              // Binary View had an image to search.
        std::string documentName;
        DocumentResultIdentity owner;
        NativeStringSearch documentSearch;  // hits mirrored, with addresses, below
        std::vector<NativeDocumentHit> documentHits;
        SourceNativeSearch modules;
        std::vector<std::string> modulePaths; // Package paths, parallel to modules.modules.
        size_t skippedOpenModule = noEntry;   // Module already open in Binary View.
    };
    struct NativeRef { uint64_t address = 0; std::string function; };
    std::shared_ptr<std::atomic_bool> nativeCancel;
    std::optional<NativeResult> native;
    std::vector<std::vector<NativeRef>> nativeRefs; // Per document hit, from the analysis cache.
    const void* nativeRefsXrefs = nullptr;
    const void* nativeRefsFunctions = nullptr;
    bool nativeRefsComplete = true;
    bool nativeBusy = false, focusBinaries = false;
    char nativeQuery[256]{};
    std::string nativeMessage;
    // Editing.
    struct EditSession {
        bool active = false, dirty = false, crlf = false, allowLossy = false;
        size_t entry = noEntry;
        std::string path, buffer, original, error, notice;
        SourceDecoding decoding;
    };
    EditSession edit;
    bool saving = false;
    std::optional<SourceSaveResult> saved;
    std::string savedEntry;
    // Owned tasks join on destruction; declared last so they finish first.
    detail::OwnedTask<NativeResult> nativeTask;
    detail::OwnedTask<SourceSaveResult> saveTask;

    static size_t styleIndex(JavaScriptPythonStyle style) { return style == JavaScriptPythonStyle::Readable ? 1 : 0; }
    PythonView& pythonView() { return document->python[styleIndex(pythonStyle)]; }
    const PythonView& pythonView() const { return document->python[styleIndex(pythonStyle)]; }
    const JavaScriptSourceResult& pythonResult() const { return pythonView().result; }

    State() : worker([this](std::stop_token stop) { run(stop); }) {
        searchWorker = std::jthread([this](std::stop_token stop) { runSearch(stop); });
    }
    ~State() {
        if (nativeCancel) nativeCancel->store(true);
        worker.request_stop();
        searchWorker.request_stop();
        epoch.fetch_add(1);
        searchEpoch.fetch_add(1);
        // Taking each lock after request_stop closes the check-then-wait window.
        { std::lock_guard lock(mutex); }
        wake.notify_all();
        { std::lock_guard lock(searchMutex); }
        searchWake.notify_all();
        if (worker.joinable()) worker.join();
        if (searchWorker.joinable()) searchWorker.join();
    }
    static size_t defaultEntry(const SourcePackage& package) {
        const auto& entries = package.entries;
        for (size_t i = 0; i < entries.size(); ++i)
            if (entries[i].path == package.entryPath && entries[i].readable) return i;
        for (size_t i = 0; i < entries.size(); ++i)
            if (entries[i].readable && entries[i].kind == SourceEntryKind::JavaScript) return i;
        for (size_t i = 0; i < entries.size(); ++i)
            if (entries[i].readable && entries[i].kind != SourceEntryKind::Other) return i;
        for (size_t i = 0; i < entries.size(); ++i)
            if (entries[i].readable) return i;
        return noEntry;
    }
    // Returns false when superseded; out is then discarded.
    static bool load(Job& next, const SourceCancel& cancelled, Result& out) {
        if (next.package) out.package = std::move(next.package);
        else {
            auto loaded = std::make_shared<SourcePackage>(LoadSourcePackage(next.path, cancelled));
            if (!loaded->ok()) out.error = loaded->error;
            else out.package = std::move(loaded);
        }
        if (cancelled()) return false;
        if (!out.package) return true;
        out.entry = next.entry == noEntry ? defaultEntry(*out.package) : next.entry;
        if (!next.entryPath.empty())
            for (size_t i = 0; i < out.package->entries.size(); ++i)
                if (out.package->entries[i].path == next.entryPath) { out.entry = i; break; }
        out.gotoOffset = next.gotoOffset;
        if (out.entry >= out.package->entries.size()) {
            out.error = "This package contains no readable entries.";
            return true;
        }
        SourceReadOptions readOptions;
        readOptions.encoding = next.encoding;
        auto read = ReadSourceEntry(*out.package, out.entry, cancelled, readOptions);
        if (cancelled()) return false;
        if (!read.ok()) { out.error = read.error; return true; }
        const auto kind = out.package->entries[out.entry].kind;
        auto doc = std::make_unique<Document>();
        doc->decoding = read.decoding;
        doc->notice = DescribeSourceDecoding(read.decoding);
        doc->diskPath = SourceEntryDiskPath(*out.package, out.entry);
        CodeFormatOptions formatOptions;
        formatOptions.cancelled = cancelled;
        if (read.binary()) {
            // Byte view: keep the text structures minimal and valid so every
            // navigation accessor stays safe without a source document.
            doc->bytes = std::move(read.bytes);
            doc->strings = ExtractSourceStrings(doc->bytes, 5, 200'000, cancelled);
            if (cancelled()) return false;
            doc->sourceRows = sourceRows(doc->source, cancelled);
            doc->prettySource.complete = false;
            doc->prettySource.diagnostic = "Formatting applies to decoded text.";
            for (const auto style : {JavaScriptPythonStyle::Readable, JavaScriptPythonStyle::Detailed}) {
                auto& view = doc->python[styleIndex(style)];
                view.result.complete = false;
                view.result.pythonStyle = style;
                view.result.pythonText = "# This entry is shown in the byte view.\n";
                view.result.lineSource = {0};
                view.result.lineSourceByte = {0};
                view.rows = sourceRows(view.result.pythonText, cancelled);
                view.pretty.complete = false;
            }
            if (cancelled()) return false;
            out.document = std::move(doc);
            return true;
        }
        doc->source = std::move(read.text);
        doc->javaScript = kind == SourceEntryKind::JavaScript;
        doc->sourceRows = sourceRows(doc->source, cancelled, doc->javaScript);
        if (cancelled()) return false;
        if (doc->javaScript) doc->prettySource = BeautifyJavaScript(doc->source, formatOptions);
        else { doc->prettySource.complete = false; doc->prettySource.diagnostic = "Formatting is available for JavaScript source."; }
        if (cancelled()) return false;
        if (doc->prettySource.complete) doc->prettySourceRows = sourceRows(doc->prettySource.text, cancelled, doc->javaScript);
        CodeSyntaxOptions colorOptions;
        colorOptions.cancelled = cancelled;
        if (lexicalKind(kind)) doc->sourceColors = ScanCodeSyntax(doc->source, CodeLanguage::JavaScript, colorOptions);
        if (cancelled()) return false;
        if (doc->javaScript && doc->prettySource.complete) doc->prettySourceColors = ScanCodeSyntax(doc->prettySource.text, CodeLanguage::JavaScript, colorOptions);
        if (cancelled()) return false;
        // Keep both presentations ready so toggling never parses or
        // formats a bundle on the render thread. Cancellation gates
        // every stage and only publishes a complete pair of caches.
        for (const auto style : {JavaScriptPythonStyle::Readable, JavaScriptPythonStyle::Detailed}) {
            auto& view = doc->python[styleIndex(style)];
            if (doc->javaScript) {
                JavaScriptSourceOptions options;
                options.cancelled = cancelled;
                options.pythonStyle = style;
                view.result = TranslateJavaScriptToPython(doc->source, options);
            } else {
                view.result.complete = false;
                view.result.pythonStyle = style;
                view.result.pythonText = "# Original source is available in the left pane.\n# Python pseudocode is supported for JavaScript files.\n";
                view.result.lineSource = {0, 0};
                view.result.lineSourceByte = {0, 0};
            }
            if (cancelled()) return false;
            view.rows = sourceRows(view.result.pythonText, cancelled);
            if (cancelled()) return false;
            view.pretty = BeautifyPseudocode(view.result.pythonText, CodeFormatLanguage::Python, formatOptions);
            if (cancelled()) return false;
            if (view.pretty.complete) view.prettyRows = sourceRows(view.pretty.text, cancelled);
            if (cancelled()) return false;
            view.colors = ScanCodeSyntax(view.result.pythonText, CodeLanguage::Python, colorOptions);
            if (cancelled()) return false;
            if (view.pretty.complete) view.prettyColors = ScanCodeSyntax(view.pretty.text, CodeLanguage::Python, colorOptions);
            if (cancelled()) return false;
            for (size_t i = 0; i < view.result.lineSource.size(); ++i) {
                if ((i & 1023) == 0 && cancelled()) return false;
                if (!view.result.lineSource[i]) continue;
                const uint32_t offset = i < view.result.lineSourceByte.size()
                    ? view.result.lineSourceByte[i]
                    : doc->sourceRows[rowAtLine(doc->sourceRows, view.result.lineSource[i])].start;
                view.sourceToPython.emplace_back(offset, static_cast<uint32_t>(i + 1));
            }
            if (!std::is_sorted(view.sourceToPython.begin(), view.sourceToPython.end()))
                std::sort(view.sourceToPython.begin(), view.sourceToPython.end());
            view.sourceToPython.erase(std::unique(view.sourceToPython.begin(), view.sourceToPython.end(),
                [](const auto& a, const auto& b) { return a.first == b.first; }), view.sourceToPython.end());
        }
        if (cancelled()) return false;
        out.document = std::move(doc);
        return true;
    }
    void run(std::stop_token stop) {
        while (!stop.stop_requested()) {
            Job next;
            {
                std::unique_lock lock(mutex);
                wake.wait(lock, [&] { return stop.stop_requested() || job.has_value(); });
                if (stop.stop_requested()) return;
                next = std::move(*job);
                job.reset();
            }
            const auto cancelled = [&] { return stop.stop_requested() || epoch.load() != next.epoch; };
            Result out;
            out.epoch = next.epoch;
            try {
                if (!load(next, cancelled, out)) continue;
            } catch (const std::exception& e) {
                out.error = std::string("Source inspection failed: ") + e.what();
                out.document.reset();
            } catch (...) {
                out.error = "Source inspection failed.";
                out.document.reset();
            }
            if (cancelled()) continue;
            std::lock_guard lock(mutex);
            if (!cancelled()) result = std::move(out);
        }
    }
    void runSearch(std::stop_token stop) {
        while (!stop.stop_requested()) {
            SearchJob next;
            {
                std::unique_lock lock(searchMutex);
                searchWake.wait(lock, [&] { return stop.stop_requested() || searchJob.has_value(); });
                if (stop.stop_requested()) return;
                next = std::move(*searchJob);
                searchJob.reset();
            }
            const auto cancelled = [&] { return stop.stop_requested() || searchEpoch.load() != next.epoch; };
            SearchReady out;
            out.epoch = next.epoch;
            try {
                SourceSearchOptions options;
                options.caseSensitive = next.caseSensitive;
                options.scannedEntries = &searchScanned;
                options.maxHits = 10'000;
                if (next.needles.size() > 1) options.maxHitsPerNeedle = 500;
                out.result = SearchSourcePackage(*next.package, next.needles, options, cancelled);
            } catch (const std::exception& e) {
                out.result = {};
                out.error = std::string("Search failed: ") + e.what();
            } catch (...) {
                out.result = {};
                out.error = "Search failed.";
            }
            if (cancelled()) continue;
            std::lock_guard lock(searchMutex);
            if (!cancelled()) searchReady = std::move(out);
        }
    }
    void enqueue(Job next) {
        next.epoch = epoch.fetch_add(1) + 1;
        busy = true;
        error.clear();
        actionMessage.clear();
        document.reset();
        selectedLine = 0;
        selectedOffset = 0;
        selectedPythonLine = 1;
        selectedPythonOffset = sourcePage = pythonPage = 0;
        filteredFunctions.clear();
        functionFilter[0] = '\0';
        findMessage.clear();
        hexOffset = hexPage = 0;
        hexMessage.clear();
        filteredStrings.clear();
        stringFilter[0] = '\0';
        token = {};
        tokenMessage.clear();
        edit = {}; // The UI blocks navigation while edits are unsaved.
        std::lock_guard lock(mutex);
        result.reset();
        job = std::move(next);
        wake.notify_one();
    }
    // ---- Tokens ----
    void pickToken(bool python, size_t at) {
        token = {};
        tokenMessage.clear();
        const auto& shown = text(python);
        if (!document || at >= shown.size()) return;
        const auto& spans = colors(python);
        auto span = std::upper_bound(spans.begin(), spans.end(), at,
            [](size_t value, const CodeTokenSpan& item) { return value < item.start; });
        if (span != spans.begin() && (--span)->kind == CodeTokenKind::String && at < size_t(span->start) + span->length) {
            size_t first = span->start, last = size_t(span->start) + span->length;
            while (first < last && std::isalpha(static_cast<unsigned char>(shown[first]))) ++first; // Python prefixes
            if (last - first >= 2 && quoteChar(shown[first]) && shown[last - 1] == shown[first]) { ++first; --last; }
            const std::string literal = shown.substr(first, last - first);
            if (!literal.empty() && literal.size() <= 256 && literal.find_first_of("\r\n") == std::string::npos)
                token = {literal, python, true, first, last};
            return;
        }
        if (!identChar(static_cast<unsigned char>(shown[at]))) return;
        size_t first = at, last = at;
        while (first > 0 && identChar(static_cast<unsigned char>(shown[first - 1]))) --first;
        while (last < shown.size() && identChar(static_cast<unsigned char>(shown[last]))) ++last;
        if (last - first > 256 || std::isdigit(static_cast<unsigned char>(shown[first]))) return;
        token = {shown.substr(first, last - first), python, false, first, last};
    }
    // Definition of the token in the original source: a translated function
    // with that name, then a declaration keyword, then an assignment target.
    std::optional<size_t> definition(const std::string& name) const {
        if (!document || name.empty()) return std::nullopt;
        std::optional<size_t> suffixed;
        for (const auto& function : pythonResult().functions) {
            if (function.name == name) return function.startByte;
            if (!suffixed && function.name.size() > name.size() &&
                function.name.compare(function.name.size() - name.size(), name.size(), name) == 0 &&
                function.name[function.name.size() - name.size() - 1] == '.') suffixed = function.startByte;
        }
        if (suffixed) return suffixed;
        const auto& source = document->source;
        std::optional<size_t> assigned;
        size_t visited = 0;
        for (size_t at = source.find(name); at != std::string::npos && visited < 200'000; at = source.find(name, at + 1), ++visited) {
            if (!wordAt(source, at, name.size())) continue;
            size_t before = at;
            while (before && (source[before - 1] == ' ' || source[before - 1] == '\t' || source[before - 1] == '*')) --before;
            size_t word = before;
            while (word && identChar(static_cast<unsigned char>(source[word - 1]))) --word;
            const std::string_view keyword(source.data() + word, before - word);
            if (keyword == "var" || keyword == "let" || keyword == "const" || keyword == "function" || keyword == "class" ||
                keyword == "def") return at;
            if (!assigned) {
                size_t after = at + name.size();
                while (after < source.size() && (source[after] == ' ' || source[after] == '\t')) ++after;
                const bool assignment = after < source.size() && source[after] == '=' &&
                    (after + 1 >= source.size() || (source[after + 1] != '=' && source[after + 1] != '>'));
                const bool property = after < source.size() && source[after] == ':' && before && (source[before - 1] == '{' || source[before - 1] == ',');
                if (assignment || property) assigned = at;
            }
        }
        return assigned;
    }
    bool goToDefinition() {
        if (!document || token.text.empty() || token.literal) return false;
        const auto found = definition(token.text);
        if (!found) { tokenMessage = "No definition of '" + token.text + "' was found in this file."; return false; }
        const std::string name = token.text;
        // A function's start may be its keyword; land on the name itself.
        size_t target = *found;
        const auto& source = document->source;
        for (size_t at = source.find(name, target); at != std::string::npos && at < *found + 256; at = source.find(name, at + 1))
            if (wordAt(source, at, name.size())) { target = at; break; }
        goToOffset(target);
        const size_t shown = displayedOffset(false, target);
        token = {name, false, false, shown, shown + name.size()};
        tokenMessage.clear();
        return true;
    }
    bool goToNextUse(bool forward) {
        if (!document || token.text.empty()) return false;
        const auto& shown = text(token.python);
        const size_t from = token.start == std::string::npos
            ? displayedOffset(token.python, token.python ? selectedPythonOffset : selectedOffset)
            : forward ? token.start + 1 : token.start;
        const size_t at = findUse(shown, token.text, from, forward, !token.literal);
        if (at == std::string::npos) { tokenMessage = "No other use of '" + token.text + "' in this view."; return false; }
        auto next = token;
        next.start = at;
        next.end = at + next.text.size();
        goToDisplayedOffset(next.python, at);
        token = next;
        tokenMessage.clear();
        return true;
    }
    // ---- Native links ----
    void startNative(AppContext& ctx, std::string needle) {
        if (needle.empty() || needle.size() > 1024) return;
        if (nativeBusy) {
            if (nativeCancel) nativeCancel->store(true);
            nativeTask.join();
            (void)nativeTask.get();
            nativeBusy = false;
        }
        std::snprintf(nativeQuery, sizeof(nativeQuery), "%s", needle.c_str());
        nativeCancel = std::make_shared<std::atomic_bool>(false);
        std::shared_ptr<const BinaryFile> image;
        DocumentResultIdentity owner;
        std::string imagePath;
        if (ctx.staticBinary().loaded()) {
            image = ctx.staticBinary().snapshot();
            owner = ctx.staticResultIdentity();
            imagePath = ctx.staticBinary().path();
        }
        auto cancel = nativeCancel;
        auto sourcePackage = package;
        const bool started = nativeTask.start([needle = std::move(needle), image, owner, imagePath, cancel, sourcePackage] {
            const SourceCancel cancelled = [cancel] { return cancel->load(); };
            NativeResult out;
            out.needle = needle;
            if (image && image->loaded()) {
                out.document = true;
                out.owner = owner;
                const auto& path = image->path();
                const auto slash = path.find_last_of("/\\");
                out.documentName = slash == std::string::npos ? path : path.substr(slash + 1);
                const auto& bytes = image->bytes();
                out.documentSearch = FindNativeString(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()),
                                                      needle, 256, cancelled);
                for (const auto& hit : out.documentSearch.hits) {
                    NativeDocumentHit row;
                    row.hit = hit;
                    row.mapped = image->offsetToVA(hit.offset, row.va);
                    for (const auto& section : image->sections())
                        if (hit.offset >= section.rawOffset && hit.offset < section.rawOffset + section.rawSize) { row.section = section.name; break; }
                    out.documentHits.push_back(std::move(row));
                }
            }
            if (sourcePackage && !cancelled()) {
                out.modules = SearchSourceNativeModules(*sourcePackage, needle, 256, cancelled);
                for (size_t i = 0; i < out.modules.modules.size(); ++i) {
                    const auto& module = out.modules.modules[i];
                    std::error_code error;
                    if (!imagePath.empty() && out.skippedOpenModule == noEntry && !module.diskPath.empty() &&
                        std::filesystem::equivalent(pathFromUtf8(module.diskPath), pathFromUtf8(imagePath), error) && !error)
                        out.skippedOpenModule = i;
                    out.modulePaths.push_back(module.entry < sourcePackage->entries.size() ? sourcePackage->entries[module.entry].path : module.diskPath);
                }
            }
            return out;
        });
        if (!started) { nativeMessage = "Could not start the native search."; return; }
        nativeBusy = true;
        nativeMessage.clear();
        native.reset();
        nativeRefs.clear();
        nativeRefsXrefs = nativeRefsFunctions = nullptr;
        focusBinaries = true;
    }
    void stopNative() {
        if (nativeCancel) nativeCancel->store(true);
    }
    void pumpNative() {
        if (!nativeBusy || !nativeTask.ready()) return;
        auto out = nativeTask.get();
        nativeBusy = false;
        if (out.modules.cancelled || out.documentSearch.cancelled) nativeMessage = "Search stopped; results are partial.";
        native = std::move(out);
        nativeRefs.clear();
        nativeRefsXrefs = nativeRefsFunctions = nullptr;
    }
    // Code references to Binary View hits, from the cached xref index of the
    // same image. Recomputed only when the cache publishes new results.
    void refreshNativeRefs(AppContext& ctx) {
        if (!native || !native->document) return;
        const auto& cache = ctx.staticAnalysisCache();
        const bool current = SameDocumentResultImage(native->owner, ctx.staticResultIdentity()) &&
                             cache.matches(ctx.staticBinary(), ctx.staticAnalysis().epoch());
        const void* xrefs = current ? cache.xrefs.get() : nullptr;
        const void* functions = current ? cache.functions.get() : nullptr;
        if (xrefs == nativeRefsXrefs && functions == nativeRefsFunctions && nativeRefs.size() == native->documentHits.size()) return;
        nativeRefsXrefs = xrefs;
        nativeRefsFunctions = functions;
        nativeRefs.assign(native->documentHits.size(), {});
        nativeRefsComplete = !cache.xrefs || !current || cache.xrefs->complete;
        if (!xrefs) return;
        std::vector<std::pair<uint64_t, size_t>> starts;
        if (cache.functions) {
            starts.reserve(cache.functions->size());
            for (size_t i = 0; i < cache.functions->size(); ++i) starts.emplace_back((*cache.functions)[i].address, i);
            std::sort(starts.begin(), starts.end());
        }
        for (size_t i = 0; i < native->documentHits.size(); ++i) {
            const auto& row = native->documentHits[i];
            if (!row.mapped) continue;
            const auto* sources = cache.xrefs->sources(row.va);
            if (!sources) continue;
            for (const uint64_t address : *sources) {
                if (nativeRefs[i].size() >= 32) break;
                NativeRef ref{address, {}};
                auto owner = std::upper_bound(starts.begin(), starts.end(), std::make_pair(address, (std::numeric_limits<size_t>::max)()));
                if (owner != starts.begin()) {
                    const auto& function = (*cache.functions)[(--owner)->second];
                    if (address < function.address + (std::max<uint64_t>)(function.size, 1)) ref.function = function.name;
                }
                nativeRefs[i].push_back(std::move(ref));
            }
        }
    }
    bool nativeCurrent(AppContext& ctx) const {
        return native && native->document && SameDocumentResultImage(native->owner, ctx.staticResultIdentity());
    }
    bool openDocumentHit(AppContext& ctx, size_t index, bool findUses) {
        if (!nativeCurrent(ctx) || index >= native->documentHits.size()) {
            nativeMessage = "Binary View changed after the search. Search again.";
            return false;
        }
        const auto& hit = native->documentHits[index].hit;
        AppContext::NativeStringLink link;
        link.owner = native->owner;
        link.fileOffset = hit.offset;
        link.expected = hit.wide ? native->documentSearch.widePattern : native->documentSearch.pattern;
        link.findUses = findUses;
        ctx.openNativeString(std::move(link));
        return true;
    }
    bool openModuleHit(AppContext& ctx, size_t module, size_t index, bool findUses) {
        if (!native || module >= native->modules.modules.size()) return false;
        const auto& item = native->modules.modules[module];
        if (index >= item.search.hits.size() || item.diskPath.empty()) return false;
        const auto& hit = item.search.hits[index];
        if (!ctx.beginBinaryLoadPath(item.diskPath)) {
            nativeMessage = ctx.documentCommandError().empty() ? "Could not open " + item.diskPath : ctx.documentCommandError();
            return false;
        }
        AppContext::NativeStringLink link;
        link.path = item.diskPath;
        link.fileOffset = hit.offset;
        link.expected = hit.wide ? item.search.widePattern : item.search.pattern;
        link.findUses = findUses;
        ctx.openNativeString(std::move(link));
        nativeMessage.clear();
        return true;
    }
    // ---- Editing ----
    bool canEdit(std::string* why = nullptr) const {
        auto refuse = [&](const char* reason) { if (why) *why = reason; return false; };
        if (!document || !package || entry >= package->entries.size() || busy) return refuse("Open a text file first.");
        if (document->binary()) return refuse("Byte views are not editable as text.");
        const auto& item = package->entries[entry];
        if (item.link || !item.readable) return refuse("This entry cannot be read, so it cannot be edited.");
        if (document->source.find('\0') != std::string::npos)
            return refuse("This file contains NUL characters; the text editor cannot hold them without truncating the file.");
        return true;
    }
    bool beginEdit() {
        if (!canEdit(&actionMessage)) return false;
        edit = {};
        edit.active = true;
        edit.entry = entry;
        edit.path = package->entries[entry].path;
        edit.decoding = document->decoding;
        const auto& source = document->source;
        size_t pairs = 0, lone = 0;
        for (size_t i = 0; i < source.size(); ++i) {
            if (source[i] == '\r' && i + 1 < source.size() && source[i + 1] == '\n') { ++pairs; ++i; }
            else if (source[i] == '\r' || source[i] == '\n') ++lone;
        }
        edit.crlf = pairs && !lone;
        edit.original = edit.crlf ? withoutCrlf(source) : source;
        edit.buffer = edit.original;
        actionMessage.clear();
        return true;
    }
    bool saveEdit() {
        if (!edit.active || saving || !package || edit.entry >= package->entries.size()) return false;
        auto encoded = EncodeSourceText(edit.crlf ? withCrlf(edit.buffer) : edit.buffer, edit.decoding, edit.allowLossy);
        if (!encoded.ok()) { edit.error = encoded.error; return false; }
        auto sourcePackage = package;
        const size_t index = edit.entry;
        if (!saveTask.start([sourcePackage, index, bytes = std::move(encoded.bytes)] {
                return SaveSourceEntry(*sourcePackage, index, bytes);
            })) { edit.error = "Could not start the save."; return false; }
        saving = true;
        edit.error.clear();
        return true;
    }
    void pumpSave() {
        if (!saving || !saveTask.ready()) return;
        auto result = saveTask.get();
        saving = false;
        if (!result.ok()) { edit.error = result.error; return; }
        savedEntry = edit.path;
        saved = std::move(result);
        const size_t offset = selectedOffset;
        const std::string path = edit.path;
        edit = {};
        // Reload so every view, search and later save starts from the new bytes.
        enqueue({0, requestedPath, {}, noEntry, SourceTextEncoding::Auto, offset, path});
    }
    void startSearch(std::vector<std::string> needles, bool caseSensitive) {
        needles.erase(std::remove(needles.begin(), needles.end(), std::string{}), needles.end());
        if (!package || needles.empty()) return;
        const uint64_t next = searchEpoch.fetch_add(1) + 1;
        searchBusy = true;
        searchResult.reset();
        searchError.clear();
        searchPackage = package;
        searchNeedles = needles;
        searchNeedleFilter = -1;
        searchFiltered.clear();
        selectedHit = noEntry;
        searchScanned.store(0);
        std::lock_guard lock(searchMutex);
        searchReady.reset();
        searchJob = SearchJob{next, package, std::move(needles), caseSensitive};
        searchWake.notify_one();
    }
    void stopSearch(bool clear) {
        searchEpoch.fetch_add(1);
        {
            std::lock_guard lock(searchMutex);
            searchJob.reset();
            searchReady.reset();
        }
        searchBusy = false;
        if (clear) {
            searchResult.reset();
            searchPackage.reset();
            searchNeedles.clear();
            searchFiltered.clear();
            searchError.clear();
            selectedHit = noEntry;
        }
    }
    void pumpSearch() {
        std::optional<SearchReady> ready;
        {
            std::lock_guard lock(searchMutex);
            if (!searchReady) return;
            ready = std::move(searchReady);
            searchReady.reset();
        }
        if (ready->epoch != searchEpoch.load()) return;
        searchResult = std::move(ready->result);
        searchError = std::move(ready->error);
        searchBusy = false;
        refilterSearch();
    }
    void refilterSearch() {
        searchFiltered.clear();
        if (!searchResult) return;
        for (size_t i = 0; i < searchResult->hits.size(); ++i)
            if (searchNeedleFilter < 0 || searchResult->hits[i].needle == static_cast<size_t>(searchNeedleFilter))
                searchFiltered.push_back(i);
    }
    void openHit(size_t index) {
        if (!searchResult || index >= searchResult->hits.size() || !package || searchPackage != package) return;
        const auto hit = searchResult->hits[index];
        if (hit.entry >= package->entries.size()) return;
        selectedHit = index;
        if (hit.needle < searchNeedles.size()) {
            std::snprintf(search, sizeof(search), "%s", searchNeedles[hit.needle].c_str());
            findPython = false;
        }
        if (document && !busy && entry == hit.entry && encoding == SourceTextEncoding::Auto && !document->binary()) {
            goToOffset(static_cast<size_t>(hit.offset));
            return;
        }
        entry = hit.entry;
        encoding = SourceTextEncoding::Auto;
        enqueue({0, {}, package, hit.entry, SourceTextEncoding::Auto, static_cast<size_t>(hit.offset)});
    }
    void computeStats() {
        stats = {};
        if (!package) return;
        for (const auto& item : package->entries) {
            ++stats.kinds[static_cast<size_t>(item.kind)];
            stats.bytes += item.size;
            stats.links += item.link;
            stats.unreadable += !item.readable;
            if (item.unpacked && !item.link) { ++stats.unpacked; stats.unpackedReadable += item.readable; }
        }
    }
    void refilter() {
        filtered.clear();
        if (!package) return;
        const std::string needle = lowerAscii(filter);
        for (size_t i = 0; i < package->entries.size(); ++i)
            if (matchesKind(package->entries[i], kindFilter) &&
                (needle.empty() || lowerAscii(package->entries[i].path).find(needle) != std::string::npos))
                filtered.push_back(i);
    }
    void refilterFunctions() {
        filteredFunctions.clear();
        if (!document) return;
        const auto needle = lowerAscii(functionFilter);
        for (size_t i = 0; i < pythonResult().functions.size(); ++i)
            if (needle.empty() || lowerAscii(pythonResult().functions[i].name).find(needle) != std::string::npos)
                filteredFunctions.push_back(i);
    }
    void refilterStrings() {
        filteredStrings.clear();
        if (!document) return;
        const auto needle = lowerAscii(stringFilter);
        for (size_t i = 0; i < document->strings.strings.size(); ++i)
            if (needle.empty() || lowerAscii(document->strings.strings[i].text).find(needle) != std::string::npos)
                filteredStrings.push_back(i);
    }
    bool formatted(bool python) const {
        return document && beautify && (python ? pythonView().pretty.complete : document->prettySource.complete);
    }
    const CodeFormatResult& format(bool python) const { return python ? pythonView().pretty : document->prettySource; }
    const std::string& text(bool python) const {
        static const std::string empty;
        if (!document) return empty;
        if (formatted(python)) return format(python).text;
        return python ? pythonResult().pythonText : document->source;
    }
    const std::vector<SourceRow>& rows(bool python) const {
        if (formatted(python)) return python ? pythonView().prettyRows : document->prettySourceRows;
        return python ? pythonView().rows : document->sourceRows;
    }
    const std::vector<CodeTokenSpan>& colors(bool python) const {
        if (formatted(python)) return python ? pythonView().prettyColors.spans : document->prettySourceColors.spans;
        return python ? pythonView().colors.spans : document->sourceColors.spans;
    }
    size_t displayedOffset(bool python, size_t rawOffset) const {
        return formatted(python) ? CodeFormatOutputOffset(format(python), rawOffset) : rawOffset;
    }
    size_t rawOffset(bool python, size_t displayOffset) const {
        if (!formatted(python)) return displayOffset;
        const auto& viewRows = rows(python);
        const auto& row = viewRows[rowAtOffset(viewRows, displayOffset)];
        const auto& mapping = format(python);
        if (displayOffset == row.start && !row.continuation && row.line &&
            row.line <= mapping.lineSource.size() && mapping.lineSource[row.line - 1] &&
            row.line <= mapping.lineSourceByte.size()) return mapping.lineSourceByte[row.line - 1];
        return CodeFormatSourceOffset(mapping, displayOffset);
    }
    uint32_t displayedLine(bool python) const {
        if (!document) return 1;
        const auto& viewRows = rows(python);
        return viewRows[rowAtOffset(viewRows, displayedOffset(python, python ? selectedPythonOffset : selectedOffset))].line;
    }
    void setBeautified(bool enabled) {
        if (beautify == enabled) return;
        beautify = enabled;
        token.start = token.end = std::string::npos; // Displayed offsets changed.
        if (!document) return;
        sourcePage = rowAtOffset(rows(false), displayedOffset(false, selectedOffset)) / rowsPerPage;
        pythonPage = rowAtOffset(rows(true), displayedOffset(true, selectedPythonOffset)) / rowsPerPage;
        scrollSource = scrollPython = true;
        gotoLine = static_cast<int>(displayedLine(gotoPython));
        findMessage.clear();
    }
    void setPythonStyle(JavaScriptPythonStyle style) {
        if (style != JavaScriptPythonStyle::Readable && style != JavaScriptPythonStyle::Detailed) return;
        if (pythonStyle == style) return;
        bool selectedFunctionHeader = false;
        if (document) {
            for (const auto& function : pythonResult().functions)
                if (function.startByte == selectedOffset && function.pythonLine == selectedPythonLine) {
                    selectedFunctionHeader = true;
                    break;
                }
        }
        pythonStyle = style;
        if (token.python) token.start = token.end = std::string::npos;
        if (!document) return;
        refilterFunctions();
        goToPython(1, false);
        goToOffset(selectedOffset);
        if (selectedFunctionHeader) {
            for (const auto& function : pythonResult().functions)
                if (function.startByte == selectedOffset && function.pythonLine) {
                    goToPython(function.pythonLine, false);
                    break;
                }
        }
        gotoLine = static_cast<int>(displayedLine(gotoPython));
        findMessage.clear();
    }
    void goToPython(uint32_t line, bool followSource = true) {
        if (!document) return;
        const auto row = rowAtLine(pythonView().rows, line);
        selectedPythonLine = pythonView().rows[row].line;
        selectedPythonOffset = pythonView().rows[row].start;
        pythonPage = rowAtOffset(rows(true), displayedOffset(true, selectedPythonOffset)) / rowsPerPage;
        scrollPython = true;
        if (gotoPython) gotoLine = static_cast<int>(displayedLine(true));
        if (followSource && selectedPythonLine <= pythonResult().lineSource.size() &&
            pythonResult().lineSource[selectedPythonLine - 1]) {
            if (selectedPythonLine <= pythonResult().lineSourceByte.size())
                goToOffset(pythonResult().lineSourceByte[selectedPythonLine - 1], false);
            else goTo(pythonResult().lineSource[selectedPythonLine - 1], false);
        }
    }
    void goToOffset(size_t offset, bool followPython = true) {
        if (!document) return;
        selectedOffset = (std::min)(offset, document->source.size());
        const auto row = rowAtOffset(document->sourceRows, selectedOffset);
        selectedLine = document->sourceRows[row].line;
        sourcePage = rowAtOffset(rows(false), displayedOffset(false, selectedOffset)) / rowsPerPage;
        scrollSource = true;
        if (!gotoPython) gotoLine = static_cast<int>(displayedLine(false));
        if (followPython && !pythonView().sourceToPython.empty()) {
            auto mapped = std::upper_bound(pythonView().sourceToPython.begin(), pythonView().sourceToPython.end(), selectedOffset,
                [](size_t p, const auto& m) { return p < m.first; });
            if (mapped != pythonView().sourceToPython.begin()) --mapped;
            goToPython(mapped->second, false);
        }
    }
    void goTo(uint32_t line, bool followPython = true) {
        if (document) goToOffset(document->sourceRows[rowAtLine(document->sourceRows, line)].start, followPython);
    }
    void goToHex(size_t offset) {
        if (!document) return;
        hexOffset = document->bytes.empty() ? 0 : (std::min)(offset, document->bytes.size() - 1);
        hexPage = hexOffset / hexRowBytes / rowsPerPage;
        scrollHex = true;
    }
    void selectFunction(size_t index) {
        if (!document || index >= pythonResult().functions.size()) return;
        const auto& function = pythonResult().functions[index];
        goToOffset(function.startByte);
        if (function.pythonLine) goToPython(function.pythonLine, false);
    }
    void goToDisplayedOffset(bool python, size_t offset) {
        const auto original = rawOffset(python, offset);
        if (python) {
            goToPython(pythonView().rows[rowAtOffset(pythonView().rows, original)].line);
            selectedPythonOffset = original;
            pythonPage = rowAtOffset(rows(true), offset) / rowsPerPage;
            if (gotoPython) gotoLine = static_cast<int>(displayedLine(true));
        } else goToOffset(original);
    }
    void goToDisplayedLine(bool python, uint32_t line) {
        if (!document) return;
        const auto& viewRows = rows(python);
        goToDisplayedOffset(python, viewRows[rowAtLine(viewRows, line)].start);
    }
    void openInBinaryView(AppContext& ctx, const std::string& path) {
        if (path.empty()) { actionMessage = "This entry is stored inside the archive; Binary View needs a file on disk."; return; }
        if (ctx.beginBinaryLoadPath(path)) {
            actionMessage.clear();
            ctx.requestedTab = "Binary View";
        } else {
            actionMessage = ctx.documentCommandError().empty() ? "Could not start opening " + path : ctx.documentCommandError();
        }
    }
    void pagination(size_t& page, size_t pages, bool& changed, bool& scroll) {
        if (pages <= 1) return;
        ImGui::BeginDisabled(page == 0);
        if (ImGui::SmallButton("Previous page")) { --page; changed = true; scroll = false; }
        ImGui::EndDisabled();
        ImGui::SameLine();
        ImGui::BeginDisabled(page + 1 == pages);
        if (ImGui::SmallButton("Next page")) { ++page; changed = true; scroll = false; }
        ImGui::EndDisabled();
        ImGui::SameLine();
        ImGui::TextDisabled("%zu / %zu", page + 1, pages);
    }
    // Uses of the selected token that start on this row; the picked one is outlined.
    void highlightUses(ImDrawList* draw, ImVec2 origin, const std::string& shown, const SourceRow& row, bool python, float height) {
        const auto& needle = token.text;
        const size_t begin = row.start, end = (std::min)(shown.size(), size_t(row.start) + row.length);
        if (needle.empty() || begin >= end) return;
        const std::string_view window(shown.data() + begin, (std::min)(shown.size(), end + needle.size() - 1) - begin);
        ImVec4 soft = theme::col::codeSelection();
        soft.w *= 0.55f;
        const ImU32 softColor = ImGui::GetColorU32(soft), strongColor = ImGui::GetColorU32(theme::col::codeSelection());
        const ImU32 outline = ImGui::GetColorU32(theme::col::accent());
        for (size_t found = window.find(needle); found != std::string_view::npos && begin + found < end; found = window.find(needle, found + 1)) {
            const size_t at = begin + found;
            if (!token.literal && !wordAt(shown, at, needle.size())) continue;
            const float x0 = origin.x + textWidth(shown, begin, at);
            const float x1 = x0 + textWidth(shown, at, (std::min)(end, at + needle.size()));
            const bool picked = python == token.python && at == token.start;
            draw->AddRectFilled(ImVec2(x0, origin.y), ImVec2(x1, origin.y + height), picked ? strongColor : softColor, 2.0f);
            if (picked) draw->AddRect(ImVec2(x0, origin.y), ImVec2(x1, origin.y + height), outline, 2.0f);
        }
    }
    void tokenMenu(AppContext& ctx) {
        if (token.text.empty()) return;
        ImGui::TextDisabled("%s", token.literal ? "String" : "Symbol");
        ImGui::SameLine();
        ImGui::TextUnformatted(token.text.c_str());
        if (ImGui::MenuItem("Go to definition", "Ctrl+Click", false, !token.literal)) goToDefinition();
        if (ImGui::MenuItem("Next use")) goToNextUse(true);
        if (ImGui::MenuItem("Previous use")) goToNextUse(false);
        if (ImGui::MenuItem("Find in all files")) { startSearch({token.text}, true); focusFind = true; }
        if (ImGui::MenuItem("Find in native code")) startNative(ctx, token.text);
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Search the image open in Binary View and this package's native modules for this exact string. JavaScript bindings register their names as strings, and the code that uses a string leads to the native implementation.");
        if (ImGui::MenuItem("Copy")) ImGui::SetClipboardText(token.text.c_str());
        ImGui::Separator();
    }
    void renderCode(AppContext& ctx, const char* id, bool python, const ImVec2& size) {
        ImGui::BeginChild(id, size, true, ImGuiWindowFlags_HorizontalScrollbar);
        ImGui::TextUnformatted(python ? "Python pseudocode" : formatted(false) ? "JavaScript (formatted)" : "Original source");
        ImGui::Separator();
        if (!document) { ImGui::EndChild(); return; }
        const auto& text = this->text(python);
        const auto& rows = this->rows(python);
        auto origin = [&](const SourceRow& row) -> uint32_t {
            const auto offset = rawOffset(python, row.start);
            if (!python) return document->sourceRows[rowAtOffset(document->sourceRows, offset)].line;
            const auto rawLine = pythonView().rows[rowAtOffset(pythonView().rows, offset)].line;
            return rawLine && rawLine <= pythonResult().lineSource.size()
                ? pythonResult().lineSource[rawLine - 1] : 0;
        };
        size_t& page = python ? pythonPage : sourcePage;
        bool pageChanged = false;
        const size_t pages = (rows.size() + rowsPerPage - 1) / rowsPerPage;
        page = (std::min)(page, pages - 1);
        pagination(page, pages, pageChanged, python ? scrollPython : scrollSource);
        const size_t first = page * rowsPerPage;
        const size_t count = (std::min)(rowsPerPage, rows.size() - first);
        ImGui::TextDisabled("%u lines | rows %zu-%zu / %zu", rows.back().line, first + 1, first + count, rows.size());
        bool& scroll = python ? scrollPython : scrollSource;
        ImGui::BeginChild("##lines", ImVec2(0, 0), false, ImGuiWindowFlags_HorizontalScrollbar);
        if (pageChanged) ImGui::SetScrollY(0);
        ui::PushMono();
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
        const float height = ImGui::GetTextLineHeight();
        const float charWidth = ImGui::CalcTextSize("M").x;
        const float gutter = charWidth * 9;
        if (scroll) {
            const size_t offset = displayedOffset(python, python ? selectedPythonOffset : selectedOffset);
            const size_t row = rowAtOffset(rows, offset);
            if (row >= first && row < first + count) {
                ImGui::SetScrollY((std::max)(0.0f, static_cast<float>(row - first) * height - height * 3));
                const auto& target = rows[row];
                const size_t end = (std::min)(offset, static_cast<size_t>(target.start) + target.length);
                const float column = gutter + ImGui::CalcTextSize(text.data() + target.start, text.data() + end).x;
                ImGui::SetScrollX((std::max)(0.0f, column - ImGui::GetContentRegionAvail().x * 0.25f));
            }
            scroll = false;
        }
        ImGuiListClipper clipper;
        const auto selectedRow = rowAtOffset(rows, displayedOffset(python, python ? selectedPythonOffset : selectedOffset));
        clipper.Begin(static_cast<int>(count), height);
        while (clipper.Step()) for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const size_t index = first + static_cast<size_t>(i);
            const SourceRow& row = rows[index];
            const uint32_t line = origin(row);
            ImGui::PushID(static_cast<int>(index));
            const auto at = ImGui::GetCursorScreenPos();
            const float width = (std::max)(ImGui::GetContentRegionAvail().x, gutter + static_cast<float>(row.length) * charWidth);
            const bool clicked = ImGui::Selectable("##line", index == selectedRow, ImGuiSelectableFlags_AllowDoubleClick, ImVec2(width, height));
            if (clicked || ImGui::IsItemClicked(ImGuiMouseButton_Right)) {
                // The byte under the pointer selects both the position and the
                // identifier or string literal there.
                const size_t column = columnAt(text, row.start, row.length, ImGui::GetIO().MousePos.x - at.x - gutter);
                const size_t rowEnd = static_cast<size_t>(row.start) + row.length;
                if (clicked) {
                    goToDisplayedOffset(python, (std::min)(column, rowEnd));
                    (python ? scrollPython : scrollSource) = false;
                }
                if (column < rowEnd) pickToken(python, column);
                else { token = {}; tokenMessage.clear(); }
                if (clicked && !token.text.empty() && !token.literal &&
                    (ImGui::GetIO().KeyCtrl || ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left))) goToDefinition();
            }
            char number[32];
            std::snprintf(number, sizeof(number), "%7u%s", row.line, row.continuation ? "+" : " ");
            if (ImGui::IsItemHovered()) {
                if (python && line) {
                    const auto originalLine = pythonView().rows[rowAtOffset(pythonView().rows, rawOffset(true, row.start))].line;
                    ImGui::SetTooltip("Displayed Python line %u -> original source line %u, byte %u", row.line, line,
                        originalLine <= pythonResult().lineSourceByte.size() ? pythonResult().lineSourceByte[originalLine - 1] : 0);
                } else ImGui::SetTooltip("Displayed line %u -> original line %u, %s %zu", row.line, line,
                    !python && !document->decoding.exact ? "decoded byte" : "byte", rawOffset(python, row.start));
            }
            // ImGui logging asks clippers for every row. Keep custom text
            // drawing visible-only even then, so logging a large page cannot
            // allocate millions of off-screen glyph vertices.
            if (ImGui::IsItemVisible()) {
                auto* draw = ImGui::GetWindowDrawList();
                draw->AddText(at, ImGui::GetColorU32(theme::col::faintText()), number);
                if (!token.text.empty()) highlightUses(draw, ImVec2(at.x + gutter, at.y), text, row, python, height);
                ui::DrawCodeText(draw, ImVec2(at.x + gutter, at.y), text, row.start, row.length,
                                 colors(python), ImGui::GetColorU32(theme::col::readingText()));
                ImGui::LogText("%.*s\n", static_cast<int>(row.length), text.data() + row.start);
            }
            if (ImGui::BeginPopupContextItem("##source_line_menu")) {
                tokenMenu(ctx);
                if (ImGui::MenuItem("Copy displayed text")) {
                    const auto copy = text.substr(row.start, row.length);
                    ImGui::SetClipboardText(copy.c_str());
                }
                if (ImGui::MenuItem(python ? "Copy all pseudocode" : "Copy displayed source"))
                    ImGui::SetClipboardText(text.c_str());
                if (!python && ImGui::MenuItem("Copy original file")) ImGui::SetClipboardText(document->source.c_str());
                ImGui::EndPopup();
            }
            ImGui::PopID();
        }
        ImGui::PopStyleVar();
        ui::PopMono();
        ImGui::EndChild();
        ImGui::EndChild();
    }
    void findBytes() {
        if (!document || !hexFind[0]) return;
        std::string pattern;
        if (hexFindBytes && !parseHexBytes(hexFind, pattern)) { hexMessage = "Enter whole hex bytes, e.g. 4D 5A 90 00."; return; }
        if (!hexFindBytes) pattern = hexFind;
        const auto& bytes = document->bytes;
        size_t at = bytes.find(pattern, (std::min)(bytes.size(), hexOffset + 1));
        if (at == std::string::npos) at = bytes.find(pattern);
        if (at == std::string::npos) { hexMessage = "Not found."; return; }
        char message[64];
        std::snprintf(message, sizeof(message), "Found at 0x%llX.", static_cast<unsigned long long>(at));
        hexMessage = message;
        goToHex(at);
    }
    void renderHex(const ImVec2& size) {
        const float k = theme::UiScale();
        const auto& bytes = document->bytes;
        ImGui::SetNextItemWidth(110.0f * k);
        const bool goEnter = ImGui::InputTextWithHint("##hex_goto", "Offset (hex)", hexGoto, sizeof(hexGoto),
            ImGuiInputTextFlags_CharsHexadecimal | ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        if ((ImGui::Button("Go##hex") || goEnter) && hexGoto[0]) {
            const auto target = std::strtoull(hexGoto, nullptr, 16);
            if (target < bytes.size()) { goToHex(static_cast<size_t>(target)); hexMessage.clear(); }
            else hexMessage = "Offset is outside this entry.";
        }
        ImGui::SameLine();
        ImGui::SetNextItemWidth((std::max)(120.0f * k, ImGui::GetContentRegionAvail().x - 170.0f * k));
        const bool findEnter = ImGui::InputTextWithHint("##hex_find", hexFindBytes ? "Find bytes, e.g. 4D 5A" : "Find text",
            hexFind, sizeof(hexFind), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        ImGui::Checkbox("Hex##hex_find_mode", &hexFindBytes);
        ImGui::SameLine();
        if (ImGui::Button("Find next##bytes") || findEnter) findBytes();
        if (!hexMessage.empty()) ImGui::TextWrapped("%s", hexMessage.c_str());
        ImGui::BeginChild("##hex_view", size, true, ImGuiWindowFlags_HorizontalScrollbar);
        if (bytes.empty()) { ImGui::TextDisabled("Empty entry."); ImGui::EndChild(); return; }
        const size_t rowsTotal = (bytes.size() + hexRowBytes - 1) / hexRowBytes;
        const size_t pages = (rowsTotal + rowsPerPage - 1) / rowsPerPage;
        hexPage = (std::min)(hexPage, pages - 1);
        bool pageChanged = false;
        pagination(hexPage, pages, pageChanged, scrollHex);
        const size_t first = hexPage * rowsPerPage;
        const size_t count = (std::min)(rowsPerPage, rowsTotal - first);
        ImGui::TextDisabled("%s | rows %zu-%zu / %zu", byteCount(bytes.size()).c_str(), first + 1, first + count, rowsTotal);
        ImGui::BeginChild("##hex_rows", ImVec2(0, 0), false, ImGuiWindowFlags_HorizontalScrollbar);
        if (pageChanged) ImGui::SetScrollY(0);
        ui::PushMono();
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
        const float height = ImGui::GetTextLineHeight();
        const float cw = ImGui::CalcTextSize("M").x;
        const float hexX = cw * 10, asciiX = cw * (10 + hexRowBytes * 3 + 2);
        const float rowWidth = asciiX + cw * (hexRowBytes + 2);
        const size_t selectedRow = hexOffset / hexRowBytes;
        if (scrollHex) {
            if (selectedRow >= first && selectedRow < first + count)
                ImGui::SetScrollY((std::max)(0.0f, static_cast<float>(selectedRow - first) * height - height * 3));
            scrollHex = false;
        }
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(count), height);
        while (clipper.Step()) for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const size_t row = first + static_cast<size_t>(i);
            const size_t offset = row * hexRowBytes;
            const size_t length = (std::min)(hexRowBytes, bytes.size() - offset);
            ImGui::PushID(static_cast<int>(row));
            const auto at = ImGui::GetCursorScreenPos();
            if (ImGui::Selectable("##hex_row", row == selectedRow, 0, ImVec2((std::max)(rowWidth, ImGui::GetContentRegionAvail().x), height)))
                hexOffset = offset;
            char offsetText[24], hexText[hexRowBytes * 3 + 2], asciiText[hexRowBytes + 1];
            std::snprintf(offsetText, sizeof(offsetText), "%08llX", static_cast<unsigned long long>(offset));
            size_t h = 0;
            for (size_t j = 0; j < hexRowBytes; ++j) {
                if (j == 8) hexText[h++] = ' ';
                if (j < length) {
                    static constexpr char digits[] = "0123456789ABCDEF";
                    const auto b = static_cast<unsigned char>(bytes[offset + j]);
                    hexText[h++] = digits[b >> 4]; hexText[h++] = digits[b & 15];
                } else { hexText[h++] = ' '; hexText[h++] = ' '; }
                hexText[h++] = ' ';
            }
            hexText[h] = '\0';
            for (size_t j = 0; j < length; ++j) {
                const auto b = static_cast<unsigned char>(bytes[offset + j]);
                asciiText[j] = b >= 0x20 && b < 0x7f ? static_cast<char>(b) : '.';
            }
            asciiText[length] = '\0';
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Offset 0x%llX (%llu)", static_cast<unsigned long long>(offset), static_cast<unsigned long long>(offset));
            if (ImGui::IsItemVisible()) {
                auto* draw = ImGui::GetWindowDrawList();
                if (row == selectedRow && hexOffset % hexRowBytes < length) {
                    const size_t column = hexOffset % hexRowBytes;
                    const float x = at.x + hexX + cw * static_cast<float>(column * 3 + (column >= 8 ? 1 : 0));
                    const ImU32 mark = ImGui::GetColorU32(ImGuiCol_TextSelectedBg);
                    draw->AddRectFilled(ImVec2(x, at.y), ImVec2(x + cw * 2, at.y + height), mark);
                    const float ax = at.x + asciiX + cw * static_cast<float>(column);
                    draw->AddRectFilled(ImVec2(ax, at.y), ImVec2(ax + cw, at.y + height), mark);
                }
                draw->AddText(at, ImGui::GetColorU32(theme::col::faintText()), offsetText);
                draw->AddText(ImVec2(at.x + hexX, at.y), ImGui::GetColorU32(theme::col::readingText()), hexText);
                draw->AddText(ImVec2(at.x + asciiX, at.y), ImGui::GetColorU32(theme::col::stringText()), asciiText);
                ImGui::LogText("%s  %s %s\n", offsetText, hexText, asciiText);
            }
            if (ImGui::BeginPopupContextItem("##hex_row_menu")) {
                if (ImGui::MenuItem("Copy offset")) {
                    char copy[24];
                    std::snprintf(copy, sizeof(copy), "0x%llX", static_cast<unsigned long long>(offset));
                    ImGui::SetClipboardText(copy);
                }
                if (ImGui::MenuItem("Copy row hex")) ImGui::SetClipboardText(hexText);
                if (ImGui::MenuItem("Copy row text")) ImGui::SetClipboardText(asciiText);
                ImGui::EndPopup();
            }
            ImGui::PopID();
        }
        ImGui::PopStyleVar();
        ui::PopMono();
        ImGui::EndChild();
        ImGui::EndChild();
    }
    void renderStrings(const ImVec2& size) {
        const auto& strings = document->strings;
        ImGui::SetNextItemWidth(-1);
        if (ImGui::InputTextWithHint("##string_filter", "Filter strings...", stringFilter, sizeof(stringFilter))) refilterStrings();
        ImGui::TextDisabled("%zu / %zu strings (ASCII/UTF-8 and UTF-16LE, 5+ characters)%s", filteredStrings.size(),
            strings.strings.size(), strings.truncated ? " | stopped at 200,000" : "");
        ImGui::BeginChild("##strings_view", size, true, ImGuiWindowFlags_HorizontalScrollbar);
        ui::PushMono();
        const float cw = ImGui::CalcTextSize("M").x;
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(filteredStrings.size()));
        while (clipper.Step()) for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
            const size_t index = filteredStrings[static_cast<size_t>(row)];
            const auto& item = strings.strings[index];
            ImGui::PushID(static_cast<int>(index));
            const auto at = ImGui::GetCursorScreenPos();
            if (ImGui::Selectable("##string", item.offset / hexRowBytes == hexOffset / hexRowBytes && byteMode == 0)) {
                byteMode = 0;
                goToHex(static_cast<size_t>(item.offset));
            }
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Offset 0x%llX | %u stored bytes | %s\nClick to show it in the hex view.",
                static_cast<unsigned long long>(item.offset), item.length, item.wide ? "UTF-16LE" : "ASCII/UTF-8");
            if (ImGui::IsItemVisible()) {
                char prefix[32];
                std::snprintf(prefix, sizeof(prefix), "%08llX %c", static_cast<unsigned long long>(item.offset), item.wide ? 'W' : 'A');
                auto* draw = ImGui::GetWindowDrawList();
                draw->AddText(at, ImGui::GetColorU32(theme::col::faintText()), prefix);
                draw->AddText(ImVec2(at.x + cw * 11, at.y), ImGui::GetColorU32(theme::col::stringText()), item.text.c_str());
                ImGui::LogText("%s %s\n", prefix, item.text.c_str());
            }
            if (ImGui::BeginPopupContextItem("##string_menu")) {
                if (ImGui::MenuItem("Copy string")) ImGui::SetClipboardText(item.text.c_str());
                ImGui::EndPopup();
            }
            ImGui::PopID();
        }
        ui::PopMono();
        ImGui::EndChild();
    }
    void renderDecoding(AppContext& ctx) {
        const float k = theme::UiScale();
        char label[64];
        if (encoding == SourceTextEncoding::Auto)
            std::snprintf(label, sizeof(label), "Auto (%s)", SourceTextEncodingName(document->decoding.encoding));
        else std::snprintf(label, sizeof(label), "%s", SourceTextEncodingName(encoding));
        ImGui::SetNextItemWidth(150.0f * k);
        if (ImGui::BeginCombo("##source_encoding", label)) {
            for (const auto option : kEncodings)
                if (ImGui::Selectable(SourceTextEncodingName(option), encoding == option) && encoding != option) {
                    encoding = option;
                    if (package && entry < package->entries.size())
                        enqueue({0, {}, package, entry, option, {}});
                }
            ImGui::EndCombo();
        }
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("How stored bytes are shown. Auto honours a byte-order mark, then decodes scripts as Node/Electron do (UTF-8; invalid bytes become U+FFFD) and shows non-text content as bytes. Choosing another option re-reads this entry.");
        if (!document) return; // A new choice cleared the document this frame.
        if (document->binary() && !document->diskPath.empty() && nativeImageFormat(document->decoding.format)) {
            ImGui::SameLine();
            if (ImGui::Button("Open in Binary View")) openInBinaryView(ctx, document->diskPath);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Open this native module through the normal checked document load. Pending saves and operations still block replacement.\n%s", document->diskPath.c_str());
        }
        if (!document->notice.empty()) {
            const bool warn = document->decoding.replaced || document->decoding.heuristic || document->binary();
            if (warn) ImGui::PushStyleColor(ImGuiCol_Text, theme::col::warn());
            else ImGui::PushStyleColor(ImGuiCol_Text, theme::col::muted());
            ImGui::TextWrapped("%s", document->notice.c_str());
            ImGui::PopStyleColor();
        }
        if (!actionMessage.empty()) ImGui::TextWrapped("%s", actionMessage.c_str());
    }
    void renderOverview() {
        if (!ImGui::TreeNodeEx("Package overview", ImGuiTreeNodeFlags_NoAutoOpenOnLog)) return;
        auto field = [](const char* name, const std::string& value) {
            if (value.empty()) return;
            ImGui::TextDisabled("%s", name);
            ImGui::SameLine();
            ImGui::TextWrapped("%s", value.c_str());
        };
        const char* kindName = package->kind == SourcePackageKind::Asar ? "ASAR archive"
            : package->kind == SourcePackageKind::Directory ? "Directory" : "Single file";
        field("Kind", kindName);
        field("Path", package->path);
        if (ImGui::SmallButton("Copy path")) ImGui::SetClipboardText(package->path.c_str());
        field("Unpacked", package->unpackedPath);
        field("Product", package->productName);
        field("Version", package->version);
        field("Description", package->description);
        field("Author", package->author);
        field("License", package->license);
        field("Electron", package->electronVersion);
        field("Entry", package->entryPath);
        char counts[256];
        std::snprintf(counts, sizeof(counts), "%zu JS, %zu TS, %zu JSON, %zu HTML, %zu CSS, %zu text, %zu other | %s",
            stats.kinds[0], stats.kinds[1], stats.kinds[2], stats.kinds[3], stats.kinds[4], stats.kinds[5], stats.kinds[6],
            byteCount(stats.bytes).c_str());
        field("Files", counts);
        if (stats.unpacked) {
            std::snprintf(counts, sizeof(counts), "%zu of %zu readable from the .unpacked directory", stats.unpackedReadable, stats.unpacked);
            field("Sidecars", counts);
        }
        if (stats.links) field("Links", std::to_string(stats.links) + " listed, not followed");
        if (!package->dependencies.empty()) {
            char label[64];
            std::snprintf(label, sizeof(label), "Dependencies (%zu%s)", package->dependencies.size(), package->dependenciesTruncated ? "+" : "");
            if (ImGui::TreeNodeEx(label, ImGuiTreeNodeFlags_NoAutoOpenOnLog)) {
                const float k = theme::UiScale();
                ImGui::BeginChild("##dependencies", ImVec2(0, (std::min)(180.0f, 18.0f * static_cast<float>(package->dependencies.size()) + 8.0f) * k), true);
                ImGuiListClipper clipper;
                clipper.Begin(static_cast<int>(package->dependencies.size()));
                while (clipper.Step()) for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                    const auto& dependency = package->dependencies[static_cast<size_t>(i)];
                    ImGui::TextUnformatted(dependency.first.c_str());
                    ImGui::SameLine();
                    ImGui::TextDisabled("%s", dependency.second.c_str());
                }
                ImGui::EndChild();
                ImGui::TreePop();
            }
        }
        if (ImGui::SmallButton("Scan for Electron APIs")) { startElectronScan(); focusFind = true; }
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Search every text entry for IPC, preload, webPreferences, process, URL and dynamic-code markers. Results are text matches to review, not conclusions.");
        ImGui::TreePop();
    }
    void startElectronScan() {
        std::vector<std::string> needles;
        for (const auto& pattern : kElectronPatterns) needles.emplace_back(pattern.needle);
        searchQuery[0] = '\0';
        startSearch(std::move(needles), false);
    }
    void renderFiles(AppContext& ctx) {
        ImGui::SetNextItemWidth(-1);
        if (ImGui::BeginCombo("##kind_filter", kKindFilters[static_cast<size_t>(kindFilter)])) {
            for (int i = 0; i < static_cast<int>(kKindFilters.size()); ++i)
                if (ImGui::Selectable(kKindFilters[static_cast<size_t>(i)], kindFilter == i)) { kindFilter = i; refilter(); }
            ImGui::EndCombo();
        }
        ImGui::SetNextItemWidth(-1);
        if (ImGui::InputTextWithHint("##file_filter", "Filter files...", filter, sizeof(filter))) refilter();
        ImGui::TextDisabled("%zu / %zu files", filtered.size(), package->entries.size());
        ImGui::BeginChild("##file_list");
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(filtered.size()));
        while (clipper.Step()) for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
            const size_t index = filtered[static_cast<size_t>(row)];
            const auto& item = package->entries[index];
            ImGui::PushID(static_cast<int>(index));
            const auto at = ImGui::GetCursorScreenPos();
            const float width = ImGui::GetContentRegionAvail().x;
            // Display filenames as text, not ImGui labels: archive paths may contain ##.
            if (ImGui::Selectable("##file", index == entry)) {
                entry = index;
                encoding = SourceTextEncoding::Auto;
                enqueue({0, {}, package, index, SourceTextEncoding::Auto, {}});
            }
            if (ImGui::IsItemVisible()) {
                auto* draw = ImGui::GetWindowDrawList();
                const auto sizeText = byteCount(item.size);
                const float sizeWidth = ImGui::CalcTextSize(sizeText.c_str()).x;
                const bool showSize = width > sizeWidth * 3.0f;
                const float clipRight = showSize ? at.x + width - sizeWidth - 6.0f : at.x + width;
                const ImVec4 clip(at.x, at.y, clipRight, at.y + ImGui::GetTextLineHeight() + 2.0f);
                draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(), at,
                    ImGui::GetColorU32(item.readable ? theme::col::readingText() : theme::col::muted()),
                    item.path.c_str(), nullptr, 0.0f, &clip);
                if (showSize) draw->AddText(ImVec2(at.x + width - sizeWidth, at.y), ImGui::GetColorU32(theme::col::faintText()), sizeText.c_str());
            }
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s\n%s | %llu bytes%s%s%s", item.path.c_str(),
                SourceEntryKindName(item.kind), static_cast<unsigned long long>(item.size),
                item.unpacked ? " | unpacked sidecar" : "",
                item.limitation.empty() ? "" : "\n", item.limitation.c_str());
            if (ImGui::BeginPopupContextItem("##file_menu")) {
                if (ImGui::MenuItem("Copy path")) ImGui::SetClipboardText(item.path.c_str());
                const bool onDisk = !item.link && (package->kind != SourcePackageKind::Asar ||
                                                   (item.unpacked && !package->unpackedPath.empty()));
                if (ImGui::MenuItem("Copy file location", nullptr, false, onDisk)) {
                    const auto disk = SourceEntryDiskPath(*package, index);
                    ImGui::SetClipboardText(disk.c_str());
                }
                if (ImGui::MenuItem("Open in Binary View", nullptr, false, onDisk && item.readable))
                    openInBinaryView(ctx, SourceEntryDiskPath(*package, index));
                if (!onDisk && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                    ImGui::SetTooltip("Bytes stored inside the archive have no file on disk.");
                if (ImGui::MenuItem("Show as bytes", nullptr, false, item.readable)) {
                    entry = index;
                    encoding = SourceTextEncoding::Bytes;
                    enqueue({0, {}, package, index, SourceTextEncoding::Bytes, {}});
                }
                ImGui::EndPopup();
            }
            ImGui::PopID();
        }
        ImGui::EndChild();
    }
    void renderTokenBar(AppContext& ctx) {
        if (token.text.empty()) return;
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("%s", token.literal ? "String" : "Symbol");
        ImGui::SameLine();
        std::string shown = token.text;
        if (shown.size() > 48) {
            size_t cut = 45;
            while (cut && (static_cast<unsigned char>(shown[cut]) & 0xc0) == 0x80) --cut;
            shown = shown.substr(0, cut) + "...";
        }
        ImGui::TextColored(theme::col::accent(), "%s", shown.c_str());
        if (shown.size() != token.text.size() && ImGui::IsItemHovered()) ImGui::SetTooltip("%s", token.text.c_str());
        auto button = [](const char* label) { flow(buttonWidth(label)); return ImGui::SmallButton(label); };
        ImGui::BeginDisabled(token.literal);
        if (button("Definition")) goToDefinition();
        ImGui::EndDisabled();
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
            ImGui::SetTooltip("Jump to where this name is defined in the original source (Ctrl+click or double-click a name).");
        if (button("Previous use")) goToNextUse(false);
        if (button("Next use")) goToNextUse(true);
        if (button("Find in files")) { startSearch({token.text}, true); focusFind = true; }
        if (button("Find in native code")) startNative(ctx, token.text);
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("Search the image open in Binary View and this package's native modules for this exact string, then open a hit at its code references and pseudocode.");
        if (button("Copy##token")) ImGui::SetClipboardText(token.text.c_str());
        if (button("Clear##token")) { token = {}; tokenMessage.clear(); }
        if (!tokenMessage.empty()) ImGui::TextDisabled("%s", tokenMessage.c_str());
    }
    void renderBinaries(AppContext& ctx) {
        const float k = theme::UiScale();
        ImGui::SetNextItemWidth(-1);
        const bool enter = ImGui::InputTextWithHint("##native_find", "Name or string to find in native code...", nativeQuery,
                                                    sizeof(nativeQuery), ImGuiInputTextFlags_EnterReturnsTrue);
        if ((ImGui::Button("Search##native") || enter) && nativeQuery[0]) startNative(ctx, nativeQuery);
        if (nativeBusy) {
            ImGui::SameLine();
            if (ImGui::SmallButton("Stop##native")) stopNative();
            ImGui::TextDisabled("Searching native code...");
        }
        if (!nativeMessage.empty()) ImGui::TextWrapped("%s", nativeMessage.c_str());
        if (!native) {
            if (!nativeBusy)
                ImGui::TextWrapped("Finds an exact string (ASCII/UTF-8 and UTF-16) in the image open in Binary View and in this package's native modules. Click a name in the source and choose Find in native code, or type one here. Bindings register JavaScript-visible names as strings; a hit's code references and pseudocode lead to the native implementation.");
            return;
        }
        refreshNativeRefs(ctx);
        ImGui::TextDisabled("Results for");
        ImGui::SameLine();
        ImGui::TextUnformatted(native->needle.c_str());
        ImGui::BeginChild("##native_results");
        const float line = ImGui::GetTextLineHeightWithSpacing();
        if (!native->document) ImGui::TextDisabled("No image was open in Binary View.");
        else {
            const bool current = nativeCurrent(ctx);
            char header[320];
            std::snprintf(header, sizeof(header), "Binary View: %s (%zu match%s%s)", native->documentName.c_str(),
                          native->documentSearch.total, native->documentSearch.total == 1 ? "" : "es",
                          native->documentSearch.truncated ? ", list bounded" : "");
            if (ImGui::TreeNodeEx("##native_document", ImGuiTreeNodeFlags_DefaultOpen, "%s", header)) {
                if (!current) ImGui::TextColored(theme::col::warn(), "Binary View changed after this search. Search again to open these matches.");
                else if (!nativeRefsComplete) ImGui::TextDisabled("The reference index is incomplete; Uses runs a fresh scan.");
                if (native->documentHits.empty()) ImGui::TextDisabled("No match in this image.");
                ImGui::BeginDisabled(!current);
                const float actions = buttonWidth("Uses") + buttonWidth("Pseudocode") + ImGui::GetStyle().ItemSpacing.x * 2;
                ImGuiListClipper clipper;
                clipper.Begin(static_cast<int>(native->documentHits.size()), line);
                while (clipper.Step()) for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
                    const size_t i = static_cast<size_t>(row);
                    const auto& item = native->documentHits[i];
                    static const std::vector<NativeRef> none;
                    const auto& refs = i < nativeRefs.size() ? nativeRefs[i] : none;
                    ImGui::PushID(row);
                    char label[256];
                    std::snprintf(label, sizeof(label), "%s 0x%llX %s%s%s##hit", item.section.empty() ? "-" : item.section.c_str(),
                                  static_cast<unsigned long long>(item.mapped ? item.va : item.hit.offset),
                                  item.hit.wide ? "UTF-16" : "ASCII", item.hit.whole ? "" : " (partial)",
                                  refs.empty() ? "" : refs.size() == 1 ? " | 1 use" : " | uses");
                    for (char* p = label; *p && !(p[0] == '#' && p[1] == '#' && p[2] == 'h'); ++p) if (*p == '#') *p = '?';
                    if (ImGui::Selectable(label, false, 0, ImVec2((std::max)(60.0f * k, ImGui::GetContentRegionAvail().x - actions), 0)))
                        openDocumentHit(ctx, i, false);
                    if (ImGui::IsItemHovered())
                        ImGui::SetTooltip("File offset 0x%llX%s%s\n%s%s\nClick to show it in Binary View.",
                            static_cast<unsigned long long>(item.hit.offset), item.mapped ? ", mapped" : ", not mapped (Hex only)",
                            item.hit.whole ? ", complete NUL-terminated string" : ", inside a longer string",
                            refs.empty() ? "No code reference in the analysis index yet." : "Code references in the analysis index: ",
                            refs.empty() ? "" : std::to_string(refs.size()).c_str());
                    if (ImGui::BeginPopupContextItem("##native_hit_menu")) {
                        if (ImGui::MenuItem("Show in Binary View")) openDocumentHit(ctx, i, false);
                        if (ImGui::MenuItem("Find code that uses it", nullptr, false, item.mapped)) openDocumentHit(ctx, i, true);
                        for (size_t r = 0; r < refs.size(); ++r) {
                            char use[256];
                            std::snprintf(use, sizeof(use), "Pseudocode at 0x%llX %s##use%zu", static_cast<unsigned long long>(refs[r].address),
                                          refs[r].function.c_str(), r);
                            if (ImGui::MenuItem(use)) ctx.gotoAddressView(ImageVA{refs[r].address}, DocumentView::Pseudocode);
                        }
                        if (ImGui::MenuItem("Copy address")) {
                            char copy[32];
                            std::snprintf(copy, sizeof(copy), "0x%llX", static_cast<unsigned long long>(item.mapped ? item.va : item.hit.offset));
                            ImGui::SetClipboardText(copy);
                        }
                        ImGui::EndPopup();
                    }
                    ImGui::SameLine();
                    ImGui::BeginDisabled(!item.mapped);
                    if (ImGui::SmallButton("Uses")) openDocumentHit(ctx, i, true);
                    ImGui::EndDisabled();
                    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                        ImGui::SetTooltip("Show the string and list the code that references it (Binary View scans the image).");
                    ImGui::SameLine();
                    ImGui::BeginDisabled(refs.empty());
                    if (ImGui::SmallButton("Pseudocode") && !refs.empty()) ctx.gotoAddressView(ImageVA{refs.front().address}, DocumentView::Pseudocode);
                    ImGui::EndDisabled();
                    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                        ImGui::SetTooltip("%s", refs.empty() ? "Available once analysis has indexed a code reference; use Uses to scan now."
                                                             : "Decompile the first function that references this string (right-click for every use).");
                    ImGui::PopID();
                }
                ImGui::EndDisabled();
                ImGui::TreePop();
            }
        }
        size_t listed = 0;
        for (size_t m = 0; m < native->modules.modules.size(); ++m) {
            if (m == native->skippedOpenModule) continue;
            const auto& module = native->modules.modules[m];
            const std::string& name = m < native->modulePaths.size() ? native->modulePaths[m] : module.diskPath;
            ++listed;
            ImGui::PushID(static_cast<int>(m));
            char header[512];
            if (!module.error.empty()) std::snprintf(header, sizeof(header), "%s (not searched)", name.c_str());
            else std::snprintf(header, sizeof(header), "%s (%zu match%s)", name.c_str(), module.search.total, module.search.total == 1 ? "" : "es");
            if (ImGui::TreeNodeEx("##native_module", module.search.hits.empty() ? 0 : ImGuiTreeNodeFlags_DefaultOpen, "%s", header)) {
                if (!module.error.empty()) ImGui::TextWrapped("%s", module.error.c_str());
                else if (!module.format.empty()) ImGui::TextDisabled("%s", module.format.c_str());
                for (size_t h = 0; h < module.search.hits.size(); ++h) {
                    const auto& hit = module.search.hits[h];
                    ImGui::PushID(static_cast<int>(h));
                    char label[128];
                    std::snprintf(label, sizeof(label), "offset 0x%llX %s%s##module_hit", static_cast<unsigned long long>(hit.offset),
                                  hit.wide ? "UTF-16" : "ASCII", hit.whole ? "" : " (partial)");
                    if (ImGui::Selectable(label)) openModuleHit(ctx, m, h, true);
                    if (ImGui::IsItemHovered())
                        ImGui::SetTooltip("Open this module in Binary View through the normal checked load (it replaces the image there), then show this string and the code that references it.\n%s", module.diskPath.c_str());
                    if (ImGui::BeginPopupContextItem("##module_hit_menu")) {
                        if (ImGui::MenuItem("Open and find uses")) openModuleHit(ctx, m, h, true);
                        if (ImGui::MenuItem("Open and show")) openModuleHit(ctx, m, h, false);
                        if (ImGui::MenuItem("Copy module path")) ImGui::SetClipboardText(module.diskPath.c_str());
                        ImGui::EndPopup();
                    }
                    ImGui::PopID();
                }
                if (module.search.truncated) ImGui::TextDisabled("List bounded to %zu matches.", module.search.hits.size());
                ImGui::TreePop();
            }
            ImGui::PopID();
        }
        if (!listed && native->skippedOpenModule == noEntry) ImGui::TextDisabled("No native module with a file on disk was found in this package.");
        if (native->skippedOpenModule != noEntry) ImGui::TextDisabled("The package module already open in Binary View is listed above.");
        if (native->modules.archivedModules)
            ImGui::TextWrapped("%zu native module(s) are stored inside the archive and were not searched; Binary View needs a file on disk.", native->modules.archivedModules);
        if (native->modules.oversizedModules)
            ImGui::TextWrapped("%zu native module(s) exceed the 512 MiB search limit.", native->modules.oversizedModules);
        ImGui::EndChild();
    }
    void renderEditor(AppContext& ctx) {
        const auto& item = package->entries[edit.entry];
        const bool archived = package->kind == SourcePackageKind::Asar && !item.unpacked;
        const std::string target = archived ? package->path : SourceEntryDiskPath(*package, edit.entry);
        ImGui::TextColored(theme::col::accent(), "Editing");
        ImGui::SameLine();
        ImGui::TextDisabled("%s%s | %s%s", SourceTextEncodingName(edit.decoding.encoding), edit.decoding.bom ? " with BOM" : "",
                            edit.crlf ? "CRLF" : "LF", edit.dirty ? " | modified" : "");
        const bool lossless = SourceDecodingLossless(edit.decoding);
        ImGui::BeginDisabled(saving || !edit.dirty || (!lossless && !edit.allowLossy));
        if (ImGui::Button("Save")) saveEdit();
        ImGui::EndDisabled();
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
            const std::string tip = archived
                ? "Rewrite " + target + " with this entry replaced: later entries move, and the entry's size and integrity hashes are recomputed. The archive's first save keeps a .disasm-backup copy."
                : "Replace " + target + " atomically. The file's first save keeps a .disasm-backup copy.";
            ImGui::SetTooltip("%s", tip.c_str());
        }
        flow(buttonWidth("Save copy as..."));
        if (ImGui::Button("Save copy as...")) {
            auto encoded = EncodeSourceText(edit.crlf ? withCrlf(edit.buffer) : edit.buffer, edit.decoding, edit.allowLossy);
            if (!encoded.ok()) edit.error = encoded.error;
            else {
                const auto slash = edit.path.find_last_of('/');
                std::string message;
                ctx.saveBytesFile(slash == std::string::npos ? edit.path : edit.path.substr(slash + 1),
                                  std::vector<uint8_t>(encoded.bytes.begin(), encoded.bytes.end()), message);
                edit.notice = message;
            }
        }
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Write the edited file somewhere else; the package is not changed.");
        const char* close = edit.dirty ? "Discard edits" : "Close editor";
        flow(buttonWidth(close));
        ImGui::BeginDisabled(saving);
        if (ImGui::Button(close)) edit = {};
        ImGui::EndDisabled();
        if (saving) { ImGui::SameLine(); ImGui::TextDisabled("Saving..."); }
        if (!edit.active) return;
        if (!lossless) {
            ImGui::PushStyleColor(ImGuiCol_Text, theme::col::warn());
            ImGui::TextWrapped("%llu invalid sequence(s) are shown as U+FFFD. Saving writes U+FFFD in their place; to keep the stored bytes, discard and reopen this file as Windows-1252.",
                               static_cast<unsigned long long>(edit.decoding.replaced));
            ImGui::PopStyleColor();
            ImGui::Checkbox("Write U+FFFD for the invalid sequences", &edit.allowLossy);
        }
        if (archived)
            ImGui::TextDisabled("Apps that enable Electron's ASAR integrity check compare a header hash stored in the executable; the save reports the old and new hash.");
        if (!edit.error.empty()) ImGui::TextColored(theme::col::bad(), "%s", edit.error.c_str());
        if (!edit.notice.empty()) ImGui::TextWrapped("%s", edit.notice.c_str());
        ui::PushMono();
        if (ImGui::InputTextMultiline("##source_editor", edit.buffer.data(), edit.buffer.capacity() + 1, ImVec2(-1, -1),
                                      ImGuiInputTextFlags_AllowTabInput | ImGuiInputTextFlags_CallbackResize, resizeEditBuffer, &edit.buffer))
            edit.dirty = edit.buffer != edit.original;
        ui::PopMono();
    }
    void renderSaved() {
        if (!saved || !package || entry >= package->entries.size() || package->entries[entry].path != savedEntry) return;
        ImGui::TextColored(theme::col::good(), "Saved");
        ImGui::SameLine();
        ImGui::TextWrapped("%s", saved->path.c_str());
        for (const auto& backup : saved->backups) ImGui::TextDisabled("Original kept as %s", backup.c_str());
        for (const auto& backup : saved->keptBackups) ImGui::TextDisabled("Earlier backup left unchanged: %s", backup.c_str());
        if (!saved->newHeaderSha256.empty()) {
            ImGui::TextWrapped("ASAR header SHA-256 %s -> %s%s. Apps with Electron's ASAR integrity check embed the old value in their executable; it must be updated there for the app to start.",
                               saved->oldHeaderSha256.c_str(), saved->newHeaderSha256.c_str(),
                               saved->integrityUpdated ? "; the entry's integrity hashes were recomputed" : "");
            if (ImGui::SmallButton("Copy old hash")) ImGui::SetClipboardText(saved->oldHeaderSha256.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy new hash")) ImGui::SetClipboardText(saved->newHeaderSha256.c_str());
            ImGui::SameLine();
        }
        if (ImGui::SmallButton("Dismiss##saved")) saved.reset();
    }
    void renderFind() {
        const float k = theme::UiScale();
        ImGui::SetNextItemWidth(-1);
        const bool enter = ImGui::InputTextWithHint("##package_find", "Find in all files...", searchQuery, sizeof(searchQuery),
            ImGuiInputTextFlags_EnterReturnsTrue);
        if ((ImGui::Button("Search") || enter) && searchQuery[0]) startSearch({searchQuery}, searchCase);
        ImGui::SameLine();
        ImGui::Checkbox("Case", &searchCase);
        ImGui::SameLine();
        if (ImGui::Button("Electron scan")) startElectronScan();
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Search every text entry for IPC, preload, webPreferences, process, URL and dynamic-code markers. Results are text matches to review, not conclusions.");
        if (searchBusy) {
            ImGui::SameLine();
            if (ImGui::SmallButton("Stop")) stopSearch(false);
            ImGui::TextDisabled("Searching %zu / %zu files...", (std::min)(searchScanned.load(), package->entries.size()), package->entries.size());
        }
        if (!searchError.empty()) ImGui::TextWrapped("%s", searchError.c_str());
        if (!searchResult) {
            if (!searchBusy) ImGui::TextWrapped("Literal, decoded-text search across every readable text entry. Binary entries are skipped.");
            return;
        }
        if (searchNeedles.size() > 1) {
            char current[160];
            if (searchNeedleFilter < 0) std::snprintf(current, sizeof(current), "All patterns (%zu shown)", searchResult->hits.size());
            else std::snprintf(current, sizeof(current), "%s (%zu)", searchNeedles[static_cast<size_t>(searchNeedleFilter)].c_str(),
                               searchResult->needleHits[static_cast<size_t>(searchNeedleFilter)]);
            ImGui::SetNextItemWidth(-1);
            if (ImGui::BeginCombo("##needle_filter", current, ImGuiComboFlags_HeightLarge)) {
                if (ImGui::Selectable("All patterns", searchNeedleFilter < 0)) { searchNeedleFilter = -1; refilterSearch(); }
                for (size_t n = 0; n < searchNeedles.size(); ++n) {
                    ImGui::PushID(static_cast<int>(n));
                    char item[160];
                    std::snprintf(item, sizeof(item), "%s  (%zu)", searchNeedles[n].c_str(), searchResult->needleHits[n]);
                    ImGui::BeginDisabled(searchResult->needleHits[n] == 0);
                    if (ImGui::Selectable(item, searchNeedleFilter == static_cast<int>(n))) { searchNeedleFilter = static_cast<int>(n); refilterSearch(); }
                    ImGui::EndDisabled();
                    if (const char* note = patternNote(searchNeedles[n]); note && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                        ImGui::SetTooltip("%s", note);
                    ImGui::PopID();
                }
                ImGui::EndCombo();
            }
        }
        size_t total = 0;
        for (const auto count : searchResult->needleHits) total += count;
        ImGui::TextDisabled("%zu match(es) in %zu searched file(s)%s%s", total, searchResult->entriesSearched,
            searchResult->truncated ? " | list bounded" : "", searchResult->cancelled ? " | stopped" : "");
        ImGui::BeginChild("##search_hits");
        const float line = ImGui::GetTextLineHeightWithSpacing();
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(searchFiltered.size()), line * 2.0f);
        while (clipper.Step()) for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
            const size_t index = searchFiltered[static_cast<size_t>(row)];
            const auto& hit = searchResult->hits[index];
            if (hit.entry >= package->entries.size()) continue;
            ImGui::PushID(static_cast<int>(index));
            const auto at = ImGui::GetCursorScreenPos();
            if (ImGui::Selectable("##hit", selectedHit == index, 0, ImVec2(0, line * 2.0f - ImGui::GetStyle().ItemSpacing.y)))
                openHit(index);
            if (ImGui::IsItemVisible()) {
                auto* draw = ImGui::GetWindowDrawList();
                char where[64];
                std::snprintf(where, sizeof(where), ":%u", hit.line);
                const std::string title = package->entries[hit.entry].path + where;
                const ImVec4 clip(at.x, at.y, at.x + ImGui::GetContentRegionAvail().x, at.y + line * 2.0f);
                draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(), at, ImGui::GetColorU32(theme::col::readingText()),
                              title.c_str(), nullptr, 0.0f, &clip);
                draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(), ImVec2(at.x + 8.0f * k, at.y + line),
                              ImGui::GetColorU32(theme::col::faintText()), hit.preview.c_str(), nullptr, 0.0f, &clip);
                ImGui::LogText("%s %s\n", title.c_str(), hit.preview.c_str());
            }
            if (ImGui::IsItemHovered()) {
                const char* note = hit.needle < searchNeedles.size() ? patternNote(searchNeedles[hit.needle]) : nullptr;
                ImGui::SetTooltip("%s line %u, decoded byte %llu\n[%s]%s%s\n%s", package->entries[hit.entry].path.c_str(), hit.line,
                    static_cast<unsigned long long>(hit.offset), hit.needle < searchNeedles.size() ? searchNeedles[hit.needle].c_str() : "",
                    note ? " " : "", note ? note : "", hit.preview.c_str());
            }
            ImGui::PopID();
        }
        ImGui::EndChild();
    }
};

SourcesTab::SourcesTab() : state_(std::make_unique<State>()) {}
SourcesTab::~SourcesTab() = default;
bool SourcesTab::busy() const { return state_->busy; }
const SourcePackage* SourcesTab::package() const { return state_->package.get(); }
const JavaScriptSourceResult* SourcesTab::pseudocode() const { return pseudocode(state_->pythonStyle); }
const JavaScriptSourceResult* SourcesTab::pseudocode(JavaScriptPythonStyle style) const {
    return state_->document ? &state_->document->python[State::styleIndex(style)].result : nullptr;
}
const std::string& SourcesTab::sourceText() const {
    static const std::string empty;
    return state_->document ? state_->document->source : empty;
}
const std::string& SourcesTab::error() const { return state_->error; }
size_t SourcesTab::selectedEntry() const { return state_->entry; }
size_t SourcesTab::selectedSourceOffset() const { return state_->selectedOffset; }
uint32_t SourcesTab::selectedPythonLine() const { return state_->selectedPythonLine; }
size_t SourcesTab::sourceDisplayRows() const { return state_->document ? state_->rows(false).size() : 0; }
size_t SourcesTab::pythonDisplayRows() const { return state_->document ? state_->rows(true).size() : 0; }
void SourcesTab::setBeautified(bool enabled) { state_->setBeautified(enabled); }
bool SourcesTab::beautified() const { return state_->beautify; }
void SourcesTab::setPythonStyle(JavaScriptPythonStyle style) { state_->setPythonStyle(style); }
JavaScriptPythonStyle SourcesTab::pythonStyle() const { return state_->pythonStyle; }
const std::string& SourcesTab::displayedSourceText() const { return state_->text(false); }
const std::string& SourcesTab::displayedPythonText() const { return state_->text(true); }
void SourcesTab::goToSourceOffset(size_t offset) { state_->goToOffset(offset); }
void SourcesTab::goToPythonLine(uint32_t line) { state_->goToPython(line); }
void SourcesTab::selectFunction(size_t index) { state_->selectFunction(index); }
void SourcesTab::setEncoding(SourceTextEncoding encoding) {
    auto& s = *state_;
    if (!s.package || s.entry >= s.package->entries.size()) return;
    s.encoding = encoding;
    s.enqueue({0, {}, s.package, s.entry, encoding, {}});
}
SourceTextEncoding SourcesTab::encoding() const { return state_->encoding; }
const SourceDecoding* SourcesTab::decoding() const { return state_->document ? &state_->document->decoding : nullptr; }
bool SourcesTab::showingBytes() const { return state_->document && state_->document->binary(); }
const std::string& SourcesTab::entryBytes() const {
    static const std::string empty;
    return state_->document ? state_->document->bytes : empty;
}
const SourceStringsResult* SourcesTab::entryStrings() const { return state_->document ? &state_->document->strings : nullptr; }
size_t SourcesTab::selectedByteOffset() const { return state_->hexOffset; }
void SourcesTab::goToByteOffset(size_t offset) { state_->goToHex(offset); }
void SourcesTab::searchPackage(std::vector<std::string> needles, bool caseSensitive) {
    state_->startSearch(std::move(needles), caseSensitive);
}
void SourcesTab::searchElectronSurface() {
    state_->startElectronScan();
    state_->focusFind = true;
}
void SourcesTab::cancelSearch() { state_->stopSearch(false); }
bool SourcesTab::searching() const { return state_->searchBusy; }
const SourceSearchResult* SourcesTab::searchResults() const {
    return state_->searchResult && state_->searchPackage == state_->package ? &*state_->searchResult : nullptr;
}
void SourcesTab::openSearchHit(size_t hit) { state_->openHit(hit); }
void SourcesTab::selectSourceToken(size_t sourceOffset) {
    auto& s = *state_;
    if (!s.document || s.document->binary()) return;
    s.goToOffset(sourceOffset);
    s.pickToken(false, s.displayedOffset(false, s.selectedOffset));
}
const std::string& SourcesTab::token() const { return state_->token.text; }
bool SourcesTab::goToDefinition() { return state_->goToDefinition(); }
bool SourcesTab::goToNextUse(bool forward) { return state_->goToNextUse(forward); }
void SourcesTab::searchBinaries(AppContext& ctx, std::string needle) { state_->startNative(ctx, std::move(needle)); }
bool SourcesTab::searchingBinaries() const { return state_->nativeBusy; }
size_t SourcesTab::binaryViewHits() const { return state_->native ? state_->native->documentHits.size() : 0; }
const SourceNativeSearch* SourcesTab::nativeModuleResults() const {
    return state_->native ? &state_->native->modules : nullptr;
}
bool SourcesTab::openBinaryViewHit(AppContext& ctx, size_t hit, bool findUses) {
    return state_->openDocumentHit(ctx, hit, findUses);
}
bool SourcesTab::openNativeModuleHit(AppContext& ctx, size_t module, size_t hit, bool findUses) {
    return state_->openModuleHit(ctx, module, hit, findUses);
}
bool SourcesTab::beginEdit() { return state_->beginEdit(); }
bool SourcesTab::editing() const { return state_->edit.active; }
bool SourcesTab::editDirty() const { return state_->edit.dirty; }
const std::string& SourcesTab::editText() const { return state_->edit.buffer; }
void SourcesTab::setEditText(std::string text) {
    auto& edit = state_->edit;
    if (!edit.active) return;
    edit.buffer = std::move(text);
    edit.dirty = edit.buffer != edit.original;
}
void SourcesTab::setEditAllowLossy(bool allow) { state_->edit.allowLossy = allow; }
bool SourcesTab::saveEdit() { return state_->saveEdit(); }
bool SourcesTab::savingEdit() const { return state_->saving; }
void SourcesTab::discardEdit() { if (!state_->saving) state_->edit = {}; }
const std::string& SourcesTab::editError() const { return state_->edit.error; }
const SourceSaveResult* SourcesTab::lastSave() const { return state_->saved ? &*state_->saved : nullptr; }
void SourcesTab::openPath(std::string path) {
    auto& s = *state_;
    s.requestedPath = path;
    s.package.reset();
    s.entry = noEntry;
    s.encoding = SourceTextEncoding::Auto;
    s.filter[0] = s.search[0] = '\0';
    s.filtered.clear();
    s.stats = {};
    s.stopSearch(true);
    s.enqueue({0, std::move(path), {}, noEntry, SourceTextEncoding::Auto, {}});
}
void SourcesTab::selectEntry(size_t index) {
    auto& s = *state_;
    if (!s.package || index >= s.package->entries.size()) return;
    s.entry = index;
    s.encoding = SourceTextEncoding::Auto;
    s.enqueue({0, {}, s.package, index, SourceTextEncoding::Auto, {}});
}
void SourcesTab::cancel() {
    auto& s = *state_;
    s.epoch.fetch_add(1);
    std::lock_guard lock(s.mutex);
    s.job.reset();
    s.result.reset();
    s.busy = false;
    s.error = "Source inspection cancelled.";
}
void SourcesTab::pump() {
    auto& s = *state_;
    s.pumpSearch();
    s.pumpNative();
    s.pumpSave();
    std::optional<State::Result> ready;
    {
        std::lock_guard lock(s.mutex);
        if (!s.result) return;
        ready = std::move(s.result);
        s.result.reset();
    }
    if (ready->epoch != s.epoch.load()) return;
    const bool newPackage = ready->package != s.package;
    s.package = std::move(ready->package);
    s.document = std::move(ready->document);
    s.entry = ready->entry;
    s.error = std::move(ready->error);
    s.busy = false;
    if (newPackage) s.computeStats();
    s.refilter();
    s.refilterFunctions();
    s.refilterStrings();
    s.goTo(1, false);
    s.goToPython(1, false);
    if (ready->gotoOffset && s.document && !s.document->binary()) s.goToOffset(*ready->gotoOffset);
}

void SourcesTab::render(AppContext& ctx) {
    auto& s = *state_;
    // Unsaved edits hold off another package until they are saved or discarded.
    const bool locked = (s.edit.active && s.edit.dirty) || s.saving;
    if (!ctx.requestedSourcePath.empty() && !locked) {
        auto path = std::move(ctx.requestedSourcePath);
        ctx.requestedSourcePath.clear();
        openPath(std::move(path));
    }
    pump();
    const float k = theme::UiScale();
    ImGui::BeginDisabled(locked);
    if (ImGui::Button("Open JavaScript / Electron...")) ctx.openSourceDialog();
    if (ctx.staticBinary().loaded() && !ctx.staticBinary().isMappedImage()) {
        ImGui::SameLine();
        if (ImGui::Button("Open app sources")) openPath(ctx.staticBinary().path());
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Look beside the active executable for resources/app.asar or resources/app/package.json.");
    }
    if (s.busy) {
        ImGui::SameLine();
        if (ImGui::Button("Cancel")) cancel();
        ImGui::TextDisabled("Reading, decoding, translating and formatting...");
    } else if (!s.requestedPath.empty()) {
        ImGui::SameLine();
        if (ImGui::Button("Reload")) openPath(s.requestedPath);
    }
    ImGui::EndDisabled();
    if (locked && !ctx.requestedSourcePath.empty())
        ImGui::TextColored(theme::col::warn(), "Another package is waiting to open. Save or discard the edits first.");
    ImGui::TextDisabled("Static source inspection and editing | JavaScript / Node.js / Electron");
    if (!s.error.empty()) ImGui::TextWrapped("%s", s.error.c_str());
    if (!s.package) {
        if (!s.busy) {
            ImGui::Spacing();
            ImGui::TextWrapped("Open a JavaScript file, app.asar, an app's package.json or folder, a macOS .app bundle, or an Electron executable. Browse every packaged file, compare JavaScript with Python-style pseudocode, search the whole package, and inspect native modules and other binary entries as hex and strings.");
            ImGui::TextWrapped("Source inspection does not run the app. Native modules on disk can be opened in Binary View; source-level JavaScript debugging and compiled V8 bytecode are not supported here.");
        }
        return;
    }
    ImGui::TextWrapped("%s | %zu files", s.package->name.c_str(), s.package->entries.size());
    if (!s.package->warnings.empty() && ImGui::TreeNode("Package notices")) {
        for (const auto& warning : s.package->warnings) {
            ImGui::Bullet();
            ImGui::SameLine();
            ImGui::TextWrapped("%s", warning.c_str());
        }
        ImGui::TreePop();
    }
    s.renderOverview();
    if (!s.package->entryPath.empty()) {
        ImGui::TextDisabled("Entry: %s", s.package->entryPath.c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton("Go to entry"))
            for (size_t i = 0; i < s.package->entries.size(); ++i)
                if (s.package->entries[i].path == s.package->entryPath) { selectEntry(i); break; }
    }
    ImGui::Separator();
    const float avail = ImGui::GetContentRegionAvail().x;
    const float navWidth = s.navMode != 0 ? (std::min)(380.0f * k, avail * 0.40f) : (std::min)(260.0f * k, avail * 0.29f);
    ImGui::BeginChild("##source_files", ImVec2(navWidth, 0), true);
    ImGui::BeginDisabled(locked);
    if (ImGui::BeginTabBar("##source_nav")) {
        if (ImGui::BeginTabItem("Files")) {
            s.navMode = 0;
            s.renderFiles(ctx);
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Find in files", nullptr, s.focusFind ? ImGuiTabItemFlags_SetSelected : ImGuiTabItemFlags_None)) {
            s.navMode = 1;
            s.renderFind();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Native code", nullptr, s.focusBinaries ? ImGuiTabItemFlags_SetSelected : ImGuiTabItemFlags_None)) {
            s.navMode = 2;
            s.renderBinaries(ctx);
            ImGui::EndTabItem();
        }
        s.focusFind = s.focusBinaries = false;
        ImGui::EndTabBar();
    }
    ImGui::EndDisabled();
    ImGui::EndChild();
    if (locked && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        ImGui::SetTooltip("Save or discard the edits to browse other files.");
    ImGui::SameLine();
    ImGui::BeginChild("##source_detail");
    if (s.entry < s.package->entries.size()) ImGui::TextWrapped("%s", s.package->entries[s.entry].path.c_str());
    if (s.edit.active && s.edit.entry < s.package->entries.size()) {
        s.renderEditor(ctx);
        if (s.edit.active) { ImGui::EndChild(); return; }
    }
    if (!s.document) { ImGui::EndChild(); return; }
    s.renderSaved();
    s.renderDecoding(ctx);
    if (!s.document) { ImGui::EndChild(); return; }
    if (s.document->binary()) {
        char stringsLabel[48];
        std::snprintf(stringsLabel, sizeof(stringsLabel), "Strings (%zu)", s.document->strings.strings.size());
        if (ImGui::RadioButton("Hex", s.byteMode == 0)) s.byteMode = 0;
        ImGui::SameLine();
        if (ImGui::RadioButton(stringsLabel, s.byteMode == 1)) s.byteMode = 1;
        if (s.byteMode == 1) s.renderStrings(ImVec2(0, 0));
        else s.renderHex(ImVec2(0, 0));
        ImGui::EndChild();
        return;
    }
    const bool compact = ImGui::GetContentRegionAvail().x < 640.0f * k;
    ImGui::SetNextItemWidth(155.0f * k);
    const char* viewNames[] = {s.formatted(false) ? "JavaScript" : "Original source", "Python pseudocode", "Side by side"};
    if (ImGui::BeginCombo("##source_view", compact && s.view == 2 ? "Python (compact)" : viewNames[s.view])) {
        for (int i = 0; i < 3; ++i)
            if (ImGui::Selectable(viewNames[i], s.view == i)) s.view = i;
        ImGui::EndCombo();
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(145.0f * k);
    const char* styleName = s.pythonStyle == JavaScriptPythonStyle::Readable ? "Readable Python" : "Detailed Python";
    if (ImGui::BeginCombo("##python_style", styleName)) {
        if (ImGui::Selectable("Readable Python", s.pythonStyle == JavaScriptPythonStyle::Readable))
            s.setPythonStyle(JavaScriptPythonStyle::Readable);
        if (ImGui::Selectable("Detailed Python", s.pythonStyle == JavaScriptPythonStyle::Detailed))
            s.setPythonStyle(JavaScriptPythonStyle::Detailed);
        ImGui::EndCombo();
    }
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Readable uses familiar Python syntax and approximates JavaScript semantics. Detailed keeps explicit JavaScript runtime operations. Both map back to the original source.");
    if (!compact) ImGui::SameLine();
    bool beautify = s.beautify;
    if (ImGui::Checkbox("Beautify", &beautify)) s.setBeautified(beautify);
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Format source and pseudocode for reading. Original file bytes and navigation targets are preserved.");
    ImGui::SameLine();
    if (ImGui::Button("Copy original")) ImGui::SetClipboardText(s.document->source.c_str());
    if (ImGui::IsItemHovered() && !s.document->decoding.exact) ImGui::SetTooltip("Copies the decoded text shown here; the stored bytes differ (see the decoding notice).");
    if (!compact && ImGui::GetContentRegionAvail().x > 180.0f * k) ImGui::SameLine();
    if (ImGui::Button("Copy source")) ImGui::SetClipboardText(s.text(false).c_str());
    ImGui::SameLine();
    if (ImGui::Button("Copy Python")) ImGui::SetClipboardText(s.text(true).c_str());
    flow(buttonWidth("Edit"));
    std::string editBlocked;
    const bool editable = s.canEdit(&editBlocked);
    ImGui::BeginDisabled(!editable);
    if (ImGui::Button("Edit")) s.beginEdit();
    ImGui::EndDisabled();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        ImGui::SetTooltip("%s", editable
            ? (s.package->kind == SourcePackageKind::Asar && !s.package->entries[s.entry].unpacked
                ? "Edit this file. Saving rewrites the archive with the new bytes (the first save keeps a .disasm-backup copy)."
                : "Edit this file. Saving replaces it atomically (the first save keeps a .disasm-backup copy).")
            : editBlocked.c_str());
    ImGui::Checkbox("Search Python", &s.findPython);
    ImGui::SetNextItemWidth((std::max)(110.0f * k, ImGui::GetContentRegionAvail().x - 80.0f * k));
    const bool findEnter = ImGui::InputTextWithHint("##source_find", s.findPython ? "Find text in Python..." : "Find text in source...", s.search, sizeof(s.search), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    const bool findClick = ImGui::Button("Find next");
    if ((findEnter || findClick) && s.search[0]) {
        const auto& text = s.text(s.findPython);
        const size_t selected = s.displayedOffset(s.findPython, s.findPython ? s.selectedPythonOffset : s.selectedOffset);
        size_t offset = text.find(s.search, (std::min)(text.size(), selected + 1));
        if (offset == std::string::npos) offset = text.find(s.search);
        if (offset == std::string::npos) s.findMessage = "Text not found (case-sensitive search).";
        else {
            s.goToDisplayedOffset(s.findPython, offset);
            s.findMessage.clear();
        }
    }
    if (!s.findMessage.empty()) ImGui::TextWrapped("%s", s.findMessage.c_str());
    if (ImGui::Checkbox("Python line", &s.gotoPython))
        s.gotoLine = static_cast<int>(s.displayedLine(s.gotoPython));
    ImGui::SameLine();
    ImGui::SetNextItemWidth(85.0f * k);
    const bool goEnter = ImGui::InputInt("##source_line", &s.gotoLine, 0, 0, ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if ((ImGui::Button("Go to line") || goEnter) && s.gotoLine > 0) {
        s.goToDisplayedLine(s.gotoPython, static_cast<uint32_t>(s.gotoLine));
    }
    if (!s.pythonResult().functions.empty()) {
        if (!compact) ImGui::SameLine();
        ImGui::SetNextItemWidth((std::max)(100.0f * k, ImGui::GetContentRegionAvail().x));
        if (ImGui::BeginCombo("##source_functions", "Functions", ImGuiComboFlags_HeightLarge)) {
            ImGui::SetNextItemWidth(-1);
            if (ImGui::InputTextWithHint("##function_filter", "Filter functions...", s.functionFilter, sizeof(s.functionFilter)))
                s.refilterFunctions();
            ImGui::TextDisabled("%zu / %zu functions", s.filteredFunctions.size(), s.pythonResult().functions.size());
            ImGui::BeginChild("##function_list", ImVec2(0, 230.0f * k));
            ImGuiListClipper functions;
            functions.Begin(static_cast<int>(s.filteredFunctions.size()));
            while (functions.Step()) for (int row = functions.DisplayStart; row < functions.DisplayEnd; ++row) {
                const auto index = s.filteredFunctions[static_cast<size_t>(row)];
                const auto& function = s.pythonResult().functions[index];
                ImGui::PushID(static_cast<int>(index));
                const auto at = ImGui::GetCursorScreenPos();
                if (ImGui::Selectable("##function")) { s.selectFunction(index); ImGui::CloseCurrentPopup(); }
                ImGui::GetWindowDrawList()->AddText(at, ImGui::GetColorU32(ImGuiCol_Text), function.name.c_str());
                if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s\nOriginal line %u, byte %u | Python line %u",
                    function.name.c_str(), function.sourceLine, function.startByte, function.pythonLine);
                ImGui::PopID();
            }
            ImGui::EndChild();
            ImGui::EndCombo();
        }
    }
    ImGui::TextWrapped("%s", s.pythonStyle == JavaScriptPythonStyle::Readable
        ? "Readable Python approximates JavaScript semantics. Original source is authoritative."
        : "Detailed Python keeps JavaScript runtime operations explicit. Original source is authoritative.");
    if (!s.pythonResult().presentationNotes.empty() && ImGui::TreeNodeEx("Presentation notes", ImGuiTreeNodeFlags_NoAutoOpenOnLog)) {
        for (const auto& note : s.pythonResult().presentationNotes) {
            ImGui::Bullet();
            ImGui::SameLine();
            ImGui::TextWrapped("%s", note.c_str());
        }
        ImGui::TreePop();
    }
    if (s.beautify && ((!s.document->prettySource.complete && s.document->javaScript) || !s.pythonView().pretty.complete)) {
        if (ImGui::TreeNode("Formatting notices")) {
            if (!s.document->prettySource.complete && s.document->javaScript)
                ImGui::TextWrapped("Source remains unformatted: %s", s.document->prettySource.diagnostic.c_str());
            if (!s.pythonView().pretty.complete)
                ImGui::TextWrapped("Pseudocode remains unformatted: %s", s.pythonView().pretty.diagnostic.c_str());
            ImGui::TreePop();
        }
    }
    const auto& diagnostics = s.pythonResult().diagnostics;
    if (!s.pythonResult().complete)
        ImGui::TextColored(theme::col::warn(), "Partial translation - original source remains available.");
    if (!diagnostics.empty()) {
        char label[96];
        std::snprintf(label, sizeof(label), "Translation notices (%zu)", diagnostics.size());
        if (ImGui::TreeNode(label)) {
            ImGui::BeginChild("##translation_notices", ImVec2(0, 110.0f * k), true);
            for (size_t i = 0; i < diagnostics.size(); ++i) {
                ImGui::PushID(static_cast<int>(i));
                char line[48]; std::snprintf(line, sizeof(line), "Line %u", diagnostics[i].sourceLine);
                if (ImGui::SmallButton(line)) s.goTo(diagnostics[i].sourceLine);
                ImGui::SameLine();
                ImGui::TextWrapped("%s", diagnostics[i].message.c_str());
                ImGui::PopID();
            }
            ImGui::EndChild();
            ImGui::TreePop();
        }
    }
    s.renderTokenBar(ctx);
    const float width = ImGui::GetContentRegionAvail().x;
    if (s.view == 2 && !compact) {
        s.renderCode(ctx, "##original", false, ImVec2((width - ImGui::GetStyle().ItemSpacing.x) * 0.5f, 0));
        ImGui::SameLine();
        s.renderCode(ctx, "##python", true, ImVec2(0, 0));
    } else s.renderCode(ctx, "##single_source", s.view != 0, ImVec2(0, 0));
    ImGui::EndChild();
}

} // namespace ds
