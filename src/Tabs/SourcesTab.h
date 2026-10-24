#pragma once
#include "ITab.h"
#include "../Core/JavaScriptPackage.h"
#include "../Core/JavaScriptSource.h"
#include <memory>

namespace ds {

// Static source inspection owns its inputs independently of native documents.
// One joined worker performs package I/O, parsing, and display translation.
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

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace ds
