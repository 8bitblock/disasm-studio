#pragma once
#include "DocumentEdit.h"

namespace ds {
class DocumentContext;
// Owner-minted provenance for one requested FILE region. This grants no
// equivalence proof; sample/solver evidence still belongs to the result.
class DocumentSynthesisWitness {
    friend class DocumentContext;
    DocumentId document_;
    uint64_t imageGeneration_ = 0, imageRevision_ = 0, epoch_ = 0, requestId_ = 0;
    uint64_t begin_ = 0, end_ = 0;
    DecoderConfig decoder_;
public:
    explicit operator bool() const noexcept { return requestId_ != 0; }
    uint64_t requestId() const noexcept { return requestId_; }
    uint64_t epoch() const noexcept { return epoch_; }
    uint64_t imageRevision() const noexcept { return imageRevision_; }
    uint64_t begin() const noexcept { return begin_; }
    uint64_t end() const noexcept { return end_; }
    const DecoderConfig& decoder() const noexcept { return decoder_; }
};
class DocumentNotesSession {
    friend class DocumentContext;
    DocumentId document_;
    uint64_t imageGeneration_ = 0, imageRevision_ = 0, id_ = 0;
public:
    explicit operator bool() const noexcept { return id_ != 0; }
};
struct SetDocumentAlgorithmLabel { ImageVA address; std::string text; };
struct ClearDocumentAlgorithmLabel { ImageVA address; };
using DocumentAlgorithmLabelOperation = std::variant<SetDocumentAlgorithmLabel, ClearDocumentAlgorithmLabel>;
struct BatchDocumentAlgorithmLabels { std::vector<DocumentAlgorithmLabelOperation> operations; };
struct SetDocumentNotes { std::string text; DocumentNotesSession session; };
struct AppendDocumentWatch { std::string expression; };
struct RemoveDocumentWatch { size_t index = 0; std::string expectedExpression; };
struct AppendDocumentSynthesis { DocumentSynthesisWitness source; PjSynthesis result; };
inline constexpr size_t kDocumentSynthesisEntries = 4096;
// The UI proves alias applicability against its exact displayed result before
// admission. Empty name resets this anchor only; the command is FILE intent.
struct SetDocumentValueAnnotation { ValueAnnotationAnchor anchor; std::string name; };
// Stable notebook identity; absent entry removes the row. The owner validates
// new FILE snapshots while unchanged historical evidence stays reviewable.
struct SetDocumentNotebookEntry { uint64_t id = 0; std::optional<NotebookEntry> entry; };
inline constexpr size_t kDocumentWatchEntries = 4096;
inline constexpr size_t kDocumentWatchTextBytes = 4096;
using DocumentAnalystMetadataCommand = std::variant<SetDocumentAlgorithmLabel, ClearDocumentAlgorithmLabel,
    BatchDocumentAlgorithmLabels, SetDocumentNotes, AppendDocumentWatch, RemoveDocumentWatch,
    SetDocumentValueAnnotation, AppendDocumentSynthesis, SetDocumentNotebookEntry>;
class PreparedDocumentAnalystMetadata {
    friend class DocumentContext;
    struct State;
    std::unique_ptr<State> state_;
    DocumentEditResult result_;
public:
    PreparedDocumentAnalystMetadata();
    ~PreparedDocumentAnalystMetadata();
    PreparedDocumentAnalystMetadata(PreparedDocumentAnalystMetadata&&) noexcept;
    PreparedDocumentAnalystMetadata& operator=(PreparedDocumentAnalystMetadata&&) noexcept;
    PreparedDocumentAnalystMetadata(const PreparedDocumentAnalystMetadata&) = delete;
    const DocumentEditResult& preview() const noexcept { return result_; }
    bool ready() const noexcept { return state_ && result_.accepted(); }
};
} // namespace ds
