#pragma once
#include "ITab.h"
#include "../Core/JavaScriptPackage.h"
#include "../Core/JavaScriptSource.h"
#include <memory>

namespace ds {

// Static source inspection owns its inputs independently of native documents.
// One joined worker performs package I/O, decoding, parsing and display
// translation; a second joined worker performs package-wide search. Native
// string searches and explicit saves run as joined owned tasks.
class SourcesTab final : public ITab {
public:
    SourcesTab();
    ~SourcesTab() override;
    const char* name() const override { return "Sources"; }
    void render(AppContext& ctx) override;

    void openPath(std::string path);
    void selectEntry(size_t index);
    void cancel();
    void pump();
    bool busy() const;
    const SourcePackage* package() const;
    // Raw output and line numbers refer to the active Python style. Both style
    // results are cached by the worker; the overload also exposes Detailed.
    const JavaScriptSourceResult* pseudocode() const;
    const JavaScriptSourceResult* pseudocode(JavaScriptPythonStyle style) const;
    const std::string& sourceText() const;
    const std::string& error() const;
    size_t selectedEntry() const;
    // Navigation uses byte offsets so distinct functions on a minified line
    // remain independently addressable. Display pages never truncate the text.
    void selectFunction(size_t index);
    void goToSourceOffset(size_t offset);
    void goToPythonLine(uint32_t line);
    size_t selectedSourceOffset() const;
    uint32_t selectedPythonLine() const;
    size_t sourceDisplayRows() const;
    size_t pythonDisplayRows() const;
    void setBeautified(bool enabled);
    bool beautified() const;
    void setPythonStyle(JavaScriptPythonStyle style);
    JavaScriptPythonStyle pythonStyle() const;
    const std::string& displayedSourceText() const;
    const std::string& displayedPythonText() const;

    // Decoding. Auto follows the byte-order mark, then runtime UTF-8 for scripts;
    // choosing another encoding (or Bytes) re-reads the selected entry.
    void setEncoding(SourceTextEncoding encoding);
    SourceTextEncoding encoding() const;
    const SourceDecoding* decoding() const;
    bool showingBytes() const;
    const std::string& entryBytes() const;
    const SourceStringsResult* entryStrings() const;
    size_t selectedByteOffset() const;
    void goToByteOffset(size_t offset);

    // Package-wide literal search runs on its own worker and never cancels or
    // replaces the document being read. Hits refer to Auto-decoded text.
    void searchPackage(std::vector<std::string> needles, bool caseSensitive = false);
    void searchElectronSurface();
    void cancelSearch();
    bool searching() const;
    const SourceSearchResult* searchResults() const;
    void openSearchHit(size_t hit);

    // Token navigation. Clicking source or pseudocode selects the identifier or
    // string literal under the cursor; these select by original-source byte.
    void selectSourceToken(size_t sourceOffset);
    const std::string& token() const;
    bool goToDefinition();          // Function list, then declarations/assignments.
    bool goToNextUse(bool forward = true);

    // Native links. A literal search (ASCII/UTF-8 and UTF-16LE) of the image open
    // in Binary View and of the package's on-disk native modules, on a third
    // worker. Opening a hit hands Binary View the file offset and the expected
    // bytes; it re-checks both before navigating or listing code references.
    void searchBinaries(AppContext& ctx, std::string needle);
    bool searchingBinaries() const;
    size_t binaryViewHits() const;              // Hits in the Binary View image.
    const SourceNativeSearch* nativeModuleResults() const;
    bool openBinaryViewHit(AppContext& ctx, size_t hit, bool findUses);
    bool openNativeModuleHit(AppContext& ctx, size_t module, size_t hit, bool findUses);

    // Editing. Text is written back in its decoded encoding (BOM and CRLF kept);
    // loose files are replaced atomically and archived entries rewrite the
    // ASAR. Each file's first save keeps "<file>.disasm-backup". Saving runs on
    // a joined task, then the package is reloaded at the same entry.
    bool beginEdit();
    bool editing() const;
    bool editDirty() const;
    const std::string& editText() const;
    void setEditText(std::string text);
    void setEditAllowLossy(bool allow);
    bool saveEdit();
    bool savingEdit() const;
    void discardEdit();
    const std::string& editError() const;
    const SourceSaveResult* lastSave() const;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace ds
