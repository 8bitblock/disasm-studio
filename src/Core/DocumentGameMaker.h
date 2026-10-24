#pragma once
#include "DocumentEdit.h"

namespace ds {
class DocumentContext;
// Saved symbolic intent only. No runtime address, pause token or native action
// can be admitted by this owner. Newly added locations require exact bytecode.
struct AddDocumentGmlBreakpoints { std::vector<GmlCodeLocation> locations; };
struct ToggleDocumentGmlBreakpoint { GmlCodeLocation location; };
struct SetDocumentGmlBreakpointEnabled { size_t index = 0; GmlSavedBreakpoint expected; bool enabled = true; };
struct RemoveDocumentGmlBreakpoint { size_t index = 0; GmlSavedBreakpoint expected; };
struct AppendDocumentGmlWatch { GmlSavedWatch watch; };
struct RemoveDocumentGmlWatch { size_t index = 0; GmlSavedWatch expected; };
using DocumentGameMakerCommand = std::variant<AddDocumentGmlBreakpoints, ToggleDocumentGmlBreakpoint,
    SetDocumentGmlBreakpointEnabled, RemoveDocumentGmlBreakpoint, AppendDocumentGmlWatch, RemoveDocumentGmlWatch>;
inline constexpr size_t kDocumentGmlWatchLabelBytes = 4096;
class PreparedDocumentGameMaker {
    friend class DocumentContext;
    struct State;
    std::unique_ptr<State> state_;
    DocumentEditResult result_;
public:
    PreparedDocumentGameMaker();
    ~PreparedDocumentGameMaker();
    PreparedDocumentGameMaker(PreparedDocumentGameMaker&&) noexcept;
    PreparedDocumentGameMaker& operator=(PreparedDocumentGameMaker&&) noexcept;
    PreparedDocumentGameMaker(const PreparedDocumentGameMaker&) = delete;
    const DocumentEditResult& preview() const noexcept { return result_; }
    bool ready() const noexcept { return state_ && result_.accepted(); }
};
} // namespace ds
