#pragma once
#include "DocumentEdit.h"
#include <memory>
#include <variant>

namespace ds {
struct UpsertDocumentTypeDefinition { TypeDefinition definition; };
struct UpsertDocumentTypeMetadata {
    std::optional<TypeDefinition> definition;
    std::optional<TypeBinding> binding;
};
struct ReplaceDocumentTypeMetadata { TypeRegistry registry; };
struct AddDocumentScalarTypes {};
struct ApplyDocumentType { ImageVA address; TypeId type = 0; std::string name; };
struct RemoveDocumentTypeApplication { TypeApplication expected; };
using DocumentTypesCommand = std::variant<UpsertDocumentTypeDefinition,
    AddDocumentScalarTypes, ApplyDocumentType, RemoveDocumentTypeApplication,
    UpsertDocumentTypeMetadata, ReplaceDocumentTypeMetadata>;
struct DocumentTypeDraftSource {
    DocumentEditTicket ticket;
    TypeId type = 0;
    std::optional<TypeDefinition> original;
};

// Registry validation and persistence snapshots are prepared on the document
// owner. A durable command invokes the configured checked store before making
// the new registry/history visible; failed storage leaves the draft retryable.
class PreparedDocumentTypes {
public:
    PreparedDocumentTypes();
    ~PreparedDocumentTypes();
    PreparedDocumentTypes(PreparedDocumentTypes&&) noexcept;
    PreparedDocumentTypes& operator=(PreparedDocumentTypes&&) noexcept;
    PreparedDocumentTypes(const PreparedDocumentTypes&) = delete;
    PreparedDocumentTypes& operator=(const PreparedDocumentTypes&) = delete;
    bool ready() const noexcept { return bool(state_); }
    const DocumentEditResult& preview() const noexcept { return result_; }
private:
    friend class DocumentContext;
    struct State;
    std::unique_ptr<State> state_;
    DocumentEditResult result_;
};
} // namespace ds
