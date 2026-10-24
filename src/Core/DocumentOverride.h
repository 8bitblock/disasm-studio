#pragma once
#include "DocumentEdit.h"

namespace ds {
// Quick Define preserves metadata already attached to a definition. Undefine
// removes that metadata; an editor replacement supplies the complete decision.
struct DefineDocumentFunction { ImageVA address; };
struct UndefineDocumentFunction { ImageVA address; };
struct SetDocumentFunctionOverride { ImageVA address; std::optional<PjFunctionOverride> value; };
struct SetDocumentDataOverride { ImageVA address; uint64_t size = 0; PjDataKind kind = PjDataKind::Data; std::string type; };
struct ClearDocumentDataOverride { ImageVA address; };
using DocumentOverrideOperation = std::variant<DefineDocumentFunction, UndefineDocumentFunction,
    SetDocumentFunctionOverride, SetDocumentDataOverride, ClearDocumentDataOverride>;
struct BatchDocumentOverrides { std::vector<DocumentOverrideOperation> operations; };
using DocumentOverrideCommand = std::variant<DefineDocumentFunction, UndefineDocumentFunction,
    SetDocumentFunctionOverride, SetDocumentDataOverride, ClearDocumentDataOverride, BatchDocumentOverrides>;

class DocumentContext;
class PreparedDocumentOverride {
    friend class DocumentContext;
    struct State;
    std::unique_ptr<State> state_;
    DocumentEditResult result_;
public:
    PreparedDocumentOverride();
    ~PreparedDocumentOverride();
    PreparedDocumentOverride(PreparedDocumentOverride&&) noexcept;
    PreparedDocumentOverride& operator=(PreparedDocumentOverride&&) noexcept;
    PreparedDocumentOverride(const PreparedDocumentOverride&) = delete;
    PreparedDocumentOverride& operator=(const PreparedDocumentOverride&) = delete;
    const DocumentEditResult& preview() const { return result_; }
    bool ready() const { return state_ && result_.accepted(); }
};
} // namespace ds
