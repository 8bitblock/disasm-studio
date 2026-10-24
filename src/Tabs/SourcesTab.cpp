#include "SourcesTab.h"
#include "../Core/CodeBeautifier.h"
#include "../Core/CodeSyntaxHighlight.h"
#include "../Ui/CodeText.h"
#include "../Ui/Fonts.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "imgui.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <thread>

namespace ds {
namespace {
constexpr size_t noEntry = std::numeric_limits<size_t>::max();
constexpr size_t rowsPerPage = 65536;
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
    };
    struct Job {
        uint64_t epoch = 0;
        std::string path;
        std::shared_ptr<const SourcePackage> package;
        size_t entry = noEntry;
    };
    struct Result {
        uint64_t epoch = 0;
        std::shared_ptr<const SourcePackage> package;
        std::unique_ptr<Document> document;
        size_t entry = noEntry;
        std::string error;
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

    static size_t styleIndex(JavaScriptPythonStyle style) { return style == JavaScriptPythonStyle::Readable ? 1 : 0; }
    PythonView& pythonView() { return document->python[styleIndex(pythonStyle)]; }
    const PythonView& pythonView() const { return document->python[styleIndex(pythonStyle)]; }
    const JavaScriptSourceResult& pythonResult() const { return pythonView().result; }

    State() : worker([this](std::stop_token stop) { run(stop); }) {}
    ~State() {
        worker.request_stop();
        epoch.fetch_add(1);
        wake.notify_all();
        if (worker.joinable()) worker.join();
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
                if (next.package) out.package = std::move(next.package);
                else {
                    auto loaded = std::make_shared<SourcePackage>(LoadSourcePackage(next.path, cancelled));
                    if (!loaded->ok()) out.error = loaded->error;
                    else out.package = std::move(loaded);
                }
                if (cancelled()) continue;
                if (out.package) {
                    out.entry = next.entry;
                    if (out.entry == noEntry) {
                        for (size_t i = 0; i < out.package->entries.size(); ++i)
                            if (out.package->entries[i].path == out.package->entryPath &&
                                out.package->entries[i].readable) { out.entry = i; break; }
                        if (out.entry == noEntry)
                            for (size_t i = 0; i < out.package->entries.size(); ++i)
                                if (out.package->entries[i].readable &&
                                    out.package->entries[i].kind == SourceEntryKind::JavaScript) { out.entry = i; break; }
                        if (out.entry == noEntry)
                            for (size_t i = 0; i < out.package->entries.size(); ++i)
                                if (out.package->entries[i].readable) { out.entry = i; break; }
                    }
                    if (out.entry < out.package->entries.size()) {
                        auto read = ReadSourceEntry(*out.package, out.entry, cancelled);
                        if (!read.ok()) out.error = read.error;
                        else {
                            auto doc = std::make_unique<Document>();
                            doc->source = std::move(read.text);
                            doc->javaScript = out.package->entries[out.entry].kind == SourceEntryKind::JavaScript;
                            doc->sourceRows = sourceRows(doc->source, cancelled,
                                doc->javaScript);
                            if (cancelled()) continue;
                            CodeFormatOptions formatOptions;
                            formatOptions.cancelled = cancelled;
                            if (doc->javaScript) doc->prettySource = BeautifyJavaScript(doc->source, formatOptions);
                            else { doc->prettySource.complete = false; doc->prettySource.diagnostic = "Formatting is available for JavaScript source."; }
                            if (cancelled()) continue;
                            if (doc->prettySource.complete) doc->prettySourceRows = sourceRows(doc->prettySource.text, cancelled, doc->javaScript);
                            CodeSyntaxOptions colorOptions;
                            colorOptions.cancelled = cancelled;
                            if (doc->javaScript) doc->sourceColors = ScanCodeSyntax(doc->source, CodeLanguage::JavaScript, colorOptions);
                            if (cancelled()) continue;
                            if (doc->javaScript && doc->prettySource.complete) doc->prettySourceColors = ScanCodeSyntax(doc->prettySource.text, CodeLanguage::JavaScript, colorOptions);
                            if (cancelled()) continue;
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
                                if (cancelled()) break;
                                view.rows = sourceRows(view.result.pythonText, cancelled);
                                if (cancelled()) break;
                                view.pretty = BeautifyPseudocode(view.result.pythonText, CodeFormatLanguage::Python, formatOptions);
                                if (cancelled()) break;
                                if (view.pretty.complete) view.prettyRows = sourceRows(view.pretty.text, cancelled);
                                if (cancelled()) break;
                                view.colors = ScanCodeSyntax(view.result.pythonText, CodeLanguage::Python, colorOptions);
                                if (cancelled()) break;
                                if (view.pretty.complete) view.prettyColors = ScanCodeSyntax(view.pretty.text, CodeLanguage::Python, colorOptions);
                                if (cancelled()) break;
                                for (size_t i = 0; i < view.result.lineSource.size(); ++i) {
                                    if ((i & 1023) == 0 && cancelled()) break;
                                    if (!view.result.lineSource[i]) continue;
                                    const uint32_t offset = i < view.result.lineSourceByte.size()
                                        ? view.result.lineSourceByte[i]
                                        : doc->sourceRows[rowAtLine(doc->sourceRows, view.result.lineSource[i])].start;
                                    view.sourceToPython.emplace_back(offset, static_cast<uint32_t>(i + 1));
                                }
                                if (cancelled()) break;
                                if (!std::is_sorted(view.sourceToPython.begin(), view.sourceToPython.end()))
                                    std::sort(view.sourceToPython.begin(), view.sourceToPython.end());
                                view.sourceToPython.erase(std::unique(view.sourceToPython.begin(), view.sourceToPython.end(),
                                    [](const auto& a, const auto& b) { return a.first == b.first; }), view.sourceToPython.end());
                            }
                            if (cancelled()) continue;
                            out.document = std::move(doc);
                        }
                    } else out.error = "This package contains no supported readable source entries.";
                }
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
    void enqueue(Job next) {
        next.epoch = epoch.fetch_add(1) + 1;
        busy = true;
        error.clear();
        document.reset();
        selectedLine = 0;
        selectedOffset = 0;
        selectedPythonLine = 1;
        selectedPythonOffset = sourcePage = pythonPage = 0;
        filteredFunctions.clear();
        functionFilter[0] = '\0';
        findMessage.clear();
        std::lock_guard lock(mutex);
        result.reset();
        job = std::move(next);
        wake.notify_one();
    }
    void refilter() {
        filtered.clear();
        if (!package) return;
        const std::string needle = lowerAscii(filter);
        for (size_t i = 0; i < package->entries.size(); ++i)
            if (needle.empty() || lowerAscii(package->entries[i].path).find(needle) != std::string::npos)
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
    void renderCode(const char* id, bool python, const ImVec2& size) {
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
        if (pages > 1) {
            ImGui::BeginDisabled(page == 0);
            if (ImGui::SmallButton("Previous page")) { --page; pageChanged = true; (python ? scrollPython : scrollSource) = false; }
            ImGui::EndDisabled();
            ImGui::SameLine();
            ImGui::BeginDisabled(page + 1 == pages);
            if (ImGui::SmallButton("Next page")) { ++page; pageChanged = true; (python ? scrollPython : scrollSource) = false; }
            ImGui::EndDisabled();
            ImGui::SameLine();
            ImGui::TextDisabled("%zu / %zu", page + 1, pages);
        }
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
            if (ImGui::Selectable("##line", index == selectedRow, 0, ImVec2(width, height))) {
                goToDisplayedOffset(python, row.start);
                (python ? scrollPython : scrollSource) = false;
            }
            char number[32];
            std::snprintf(number, sizeof(number), "%7u%s", row.line, row.continuation ? "+" : " ");
            if (ImGui::IsItemHovered()) {
                if (python && line) {
                    const auto originalLine = pythonView().rows[rowAtOffset(pythonView().rows, rawOffset(true, row.start))].line;
                    ImGui::SetTooltip("Displayed Python line %u -> original source line %u, byte %u", row.line, line,
                        originalLine <= pythonResult().lineSourceByte.size() ? pythonResult().lineSourceByte[originalLine - 1] : 0);
                } else ImGui::SetTooltip("Displayed line %u -> original line %u, byte %zu", row.line, line, rawOffset(python, row.start));
            }
            // ImGui logging asks clippers for every row. Keep custom text
            // drawing visible-only even then, so logging a large page cannot
            // allocate millions of off-screen glyph vertices.
            if (ImGui::IsItemVisible()) {
                auto* draw = ImGui::GetWindowDrawList();
                draw->AddText(at, ImGui::GetColorU32(theme::col::faintText()), number);
                ui::DrawCodeText(draw, ImVec2(at.x + gutter, at.y), text, row.start, row.length,
                                 colors(python), ImGui::GetColorU32(theme::col::readingText()));
                ImGui::LogText("%.*s\n", static_cast<int>(row.length), text.data() + row.start);
            }
            if (ImGui::BeginPopupContextItem("##source_line_menu")) {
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
void SourcesTab::openPath(std::string path) {
    auto& s = *state_;
    s.requestedPath = path;
    s.package.reset();
    s.entry = noEntry;
    s.filter[0] = s.search[0] = '\0';
    s.filtered.clear();
    s.enqueue({0, std::move(path), {}, noEntry});
}
void SourcesTab::selectEntry(size_t index) {
    auto& s = *state_;
    if (!s.package || index >= s.package->entries.size()) return;
    s.entry = index;
    s.enqueue({0, {}, s.package, index});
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
    std::optional<State::Result> ready;
    {
        std::lock_guard lock(s.mutex);
        if (!s.result) return;
        ready = std::move(s.result);
        s.result.reset();
    }
    if (ready->epoch != s.epoch.load()) return;
    s.package = std::move(ready->package);
    s.document = std::move(ready->document);
    s.entry = ready->entry;
    s.error = std::move(ready->error);
    s.busy = false;
    s.refilter();
    s.refilterFunctions();
    s.goTo(1, false);
    s.goToPython(1, false);
}

void SourcesTab::render(AppContext& ctx) {
    auto& s = *state_;
    if (!ctx.requestedSourcePath.empty()) {
        auto path = std::move(ctx.requestedSourcePath);
        ctx.requestedSourcePath.clear();
        openPath(std::move(path));
    }
    pump();
    const float k = theme::UiScale();
    if (ImGui::Button("Open JavaScript / Electron...")) ctx.openSourceDialog();
    if (ctx.staticBinary().loaded() && !ctx.staticBinary().isMappedImage()) {
        ImGui::SameLine();
        if (ImGui::Button("Open app sources")) openPath(ctx.staticBinary().path());
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Look beside the active executable for resources/app.asar or resources/app/package.json.");
    }
    if (s.busy) {
        ImGui::SameLine();
        if (ImGui::Button("Cancel")) cancel();
        ImGui::TextDisabled("Reading, translating and formatting source...");
    } else if (!s.requestedPath.empty()) {
        ImGui::SameLine();
        if (ImGui::Button("Reload")) openPath(s.requestedPath);
    }
    ImGui::TextDisabled("Static source inspection | JavaScript / Node.js / Electron");
    if (!s.error.empty()) ImGui::TextWrapped("%s", s.error.c_str());
    if (!s.package) {
        if (!s.busy) {
            ImGui::Spacing();
            ImGui::TextWrapped("Open a JavaScript file, app.asar, an app's package.json, or an Electron executable. Browse packaged files and compare JavaScript with Python-style pseudocode.");
            ImGui::TextWrapped("Source inspection does not run the app. Native binaries remain available in Binary View; source-level JavaScript debugging and compiled V8 bytecode are not supported here.");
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
    if (!s.package->entryPath.empty()) {
        ImGui::TextDisabled("Entry: %s", s.package->entryPath.c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton("Go to entry"))
            for (size_t i = 0; i < s.package->entries.size(); ++i)
                if (s.package->entries[i].path == s.package->entryPath) { selectEntry(i); break; }
    }
    ImGui::Separator();
    const float navWidth = (std::min)(260.0f * k, ImGui::GetContentRegionAvail().x * 0.29f);
    ImGui::BeginChild("##source_files", ImVec2(navWidth, 0), true);
    ImGui::SetNextItemWidth(-1);
    if (ImGui::InputTextWithHint("##file_filter", "Filter files...", s.filter, sizeof(s.filter))) s.refilter();
    ImGui::TextDisabled("%zu / %zu files", s.filtered.size(), s.package->entries.size());
    ImGui::BeginChild("##file_list");
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(s.filtered.size()));
    while (clipper.Step()) for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
        const size_t index = s.filtered[static_cast<size_t>(row)];
        const auto& entry = s.package->entries[index];
        ImGui::PushID(static_cast<int>(index));
        if (!entry.readable) ImGui::PushStyleColor(ImGuiCol_Text, theme::col::muted());
        // Display filenames as text, not ImGui labels: archive paths may contain ##.
        const auto at = ImGui::GetCursorScreenPos();
        if (ImGui::Selectable("##file", index == s.entry)) selectEntry(index);
        ImGui::GetWindowDrawList()->AddText(at, ImGui::GetColorU32(ImGuiCol_Text), entry.path.c_str());
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s\n%s | %llu bytes%s%s", entry.path.c_str(),
            SourceEntryKindName(entry.kind), static_cast<unsigned long long>(entry.size),
            entry.limitation.empty() ? "" : "\n", entry.limitation.c_str());
        if (!entry.readable) ImGui::PopStyleColor();
        ImGui::PopID();
    }
    ImGui::EndChild();
    ImGui::EndChild();
    ImGui::SameLine();
    ImGui::BeginChild("##source_detail");
    if (s.entry < s.package->entries.size()) ImGui::TextWrapped("%s", s.package->entries[s.entry].path.c_str());
    if (!s.document) { ImGui::EndChild(); return; }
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
    if (!compact && ImGui::GetContentRegionAvail().x > 180.0f * k) ImGui::SameLine();
    if (ImGui::Button("Copy source")) ImGui::SetClipboardText(s.text(false).c_str());
    ImGui::SameLine();
    if (ImGui::Button("Copy Python")) ImGui::SetClipboardText(s.text(true).c_str());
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
    const float width = ImGui::GetContentRegionAvail().x;
    if (s.view == 2 && !compact) {
        s.renderCode("##original", false, ImVec2((width - ImGui::GetStyle().ItemSpacing.x) * 0.5f, 0));
        ImGui::SameLine();
        s.renderCode("##python", true, ImVec2(0, 0));
    } else s.renderCode("##single_source", s.view != 0, ImVec2(0, 0));
    ImGui::EndChild();
}

} // namespace ds
