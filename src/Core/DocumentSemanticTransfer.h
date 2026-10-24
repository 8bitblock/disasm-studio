#pragma once
#include "DocumentEdit.h"
#include "SemanticTransfer.h"
#include <atomic>

namespace ds {

class DocumentContext;
class SemanticTransferSource;
class BinaryFile;
// Captured on the document owner before comparison. The worker analyzes this
// exact immutable image, including FILE edits, mapping and decoder settings.
class SemanticTransferImageSnapshot {
    friend class DocumentContext;
    DocumentEditTicket ticket_;
    DecoderConfig decoder_;
    std::shared_ptr<const BinaryFile> image_;
public:
    const std::shared_ptr<const BinaryFile>& image() const noexcept { return image_; }
    const DecoderConfig& decoder() const noexcept { return decoder_; }
    bool matches(const DocumentEditTicket& ticket, const DecoderConfig& decoder) const noexcept {
        return image_ && ticket.document == ticket_.document &&
            ticket.imageGeneration == ticket_.imageGeneration &&
            ticket.imageRevision == ticket_.imageRevision && decoder == decoder_;
    }
};
// A comparison owner issues one direction-bound selection token. Retirement
// revokes already prepared edits while their immutable evidence stays alive.
class SemanticTransferTicket {
    friend class SemanticTransferSource;
    friend class DocumentContext;
    struct Evidence {
        std::atomic<bool> current{true};
        std::shared_ptr<const SemanticImage> left, right;
        SemanticTransferImageSnapshot leftImage, rightImage;
        std::vector<MetadataTransferProposal> proposals;
    };
    std::shared_ptr<const Evidence> evidence_;
    MetadataTransferDirection direction_ = MetadataTransferDirection::LeftToRight;
public:
    bool current() const noexcept { return evidence_ && evidence_->current.load(std::memory_order_acquire); }
    MetadataTransferDirection direction() const noexcept { return direction_; }
    bool matchesTarget(const DocumentEditTicket& ticket, const DecoderConfig& decoder) const noexcept {
        if (!current()) return false;
        if (direction_ == MetadataTransferDirection::LeftToRight) return evidence_->rightImage.matches(ticket, decoder);
        if (direction_ == MetadataTransferDirection::RightToLeft) return evidence_->leftImage.matches(ticket, decoder);
        return false;
    }
};

class SemanticTransferSource {
    std::shared_ptr<SemanticTransferTicket::Evidence> evidence_;
public:
    SemanticTransferSource() = default;
    ~SemanticTransferSource() { retire(); }
    SemanticTransferSource(const SemanticTransferSource&) = delete;
    SemanticTransferSource& operator=(const SemanticTransferSource&) = delete;
    void install(SemanticImage left, SemanticImage right,
        std::vector<MetadataTransferProposal> proposals,
        SemanticTransferImageSnapshot leftImage = {}, SemanticTransferImageSnapshot rightImage = {});
    std::shared_ptr<const SemanticImage> left() const noexcept { return evidence_ ? evidence_->left : nullptr; }
    std::shared_ptr<const SemanticImage> right() const noexcept { return evidence_ ? evidence_->right : nullptr; }
    void retire() noexcept;
    SemanticTransferTicket ticket(MetadataTransferDirection direction) const noexcept;
    const std::vector<MetadataTransferProposal>& proposals() const noexcept;
};

struct DocumentSemanticTransferSelection {
    SemanticTransferTicket source;
    std::vector<size_t> indices;
};
struct DocumentSemanticTransferRow {
    size_t index = 0;
    SemanticTransferApplyResult result;
};
struct DocumentSemanticTransferResult {
    DocumentEditResult edit;
    std::vector<DocumentSemanticTransferRow> rows;
};
class PreparedDocumentSemanticTransfer {
    friend class DocumentContext;
    struct State;
    std::unique_ptr<State> state_;
    DocumentSemanticTransferResult result_;
public:
    PreparedDocumentSemanticTransfer();
    ~PreparedDocumentSemanticTransfer();
    PreparedDocumentSemanticTransfer(PreparedDocumentSemanticTransfer&&) noexcept;
    PreparedDocumentSemanticTransfer& operator=(PreparedDocumentSemanticTransfer&&) noexcept;
    PreparedDocumentSemanticTransfer(const PreparedDocumentSemanticTransfer&) = delete;
    PreparedDocumentSemanticTransfer& operator=(const PreparedDocumentSemanticTransfer&) = delete;
    const DocumentSemanticTransferResult& preview() const noexcept { return result_; }
    bool ready() const noexcept { return state_ && result_.edit.accepted(); }
};
} // namespace ds
