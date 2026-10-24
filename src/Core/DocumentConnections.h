#pragma once
#include "DocumentEdit.h"

namespace ds {
class DocumentContext;
inline constexpr size_t kDocumentConnectionAppendRetention = 512;
inline constexpr size_t kDocumentConnectionLoadedEntries = 8192;

// A pasted envelope belongs to one image and one displayed timeline. Unrelated
// metadata can be explicitly retried; a competing timeline edit cannot rebind it.
class DocumentConnectionsDraft {
    friend class DocumentContext;
    DocumentEditTicket ticket_;
    uint64_t generation_ = 0;
public:
    explicit operator bool() const noexcept { return static_cast<bool>(ticket_.document); }
};
struct AppendDocumentConnection { ConnectionEnvelope event; };
struct ClearDocumentConnections {};
using DocumentConnectionsCommand = std::variant<AppendDocumentConnection, ClearDocumentConnections>;

class PreparedDocumentConnections {
    friend class DocumentContext;
    struct State;
    std::unique_ptr<State> state_;
    DocumentEditResult result_;
public:
    PreparedDocumentConnections();
    ~PreparedDocumentConnections();
    PreparedDocumentConnections(PreparedDocumentConnections&&) noexcept;
    PreparedDocumentConnections& operator=(PreparedDocumentConnections&&) noexcept;
    PreparedDocumentConnections(const PreparedDocumentConnections&) = delete;
    const DocumentEditResult& preview() const noexcept { return result_; }
    bool ready() const noexcept { return state_ && result_.accepted(); }
};
} // namespace ds
