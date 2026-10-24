#pragma once
#include "DocumentEdit.h"

namespace ds {
class DocumentContext;
inline constexpr size_t kDocumentBreakpointEntries = 65'536;
inline constexpr size_t kDocumentBreakpointConditionBytes = 4096;
inline constexpr uint32_t kDocumentBreakpointEveryN = 0x7fffffff;
struct AddDocumentBreakpoints { std::vector<ImageVA> addresses; };
struct RemoveDocumentBreakpoint { ImageVA address; };
struct SetDocumentBreakpointEnabled { ImageVA address; bool enabled = true; };
struct SetDocumentBreakpointCondition { ImageVA address; std::string condition; bool create = false; };
struct SetDocumentBreakpointEveryN { ImageVA address; uint32_t everyN = 0; };
using DocumentBreakpointCommand = std::variant<AddDocumentBreakpoints, RemoveDocumentBreakpoint,
    SetDocumentBreakpointEnabled, SetDocumentBreakpointCondition, SetDocumentBreakpointEveryN>;

class PreparedDocumentBreakpoint {
    friend class DocumentContext;
    struct State;
    std::unique_ptr<State> state_;
    DocumentEditResult result_;
public:
    PreparedDocumentBreakpoint();
    ~PreparedDocumentBreakpoint();
    PreparedDocumentBreakpoint(PreparedDocumentBreakpoint&&) noexcept;
    PreparedDocumentBreakpoint& operator=(PreparedDocumentBreakpoint&&) noexcept;
    PreparedDocumentBreakpoint(const PreparedDocumentBreakpoint&) = delete;
    const DocumentEditResult& preview() const noexcept { return result_; }
    bool ready() const noexcept { return state_ && result_.accepted(); }
};

// Prepares only changed strings/nodes plus destination buckets. This is a read
// mirror helper, not document authority; the owning transaction still checks its
// exact ticket. Prepare it before native queue admission, then publish by moves.
class PreparedDocumentBreakpointMirror {
    struct State;
    std::unique_ptr<State> state_;
public:
    PreparedDocumentBreakpointMirror();
    ~PreparedDocumentBreakpointMirror();
    PreparedDocumentBreakpointMirror(PreparedDocumentBreakpointMirror&&) noexcept;
    PreparedDocumentBreakpointMirror& operator=(PreparedDocumentBreakpointMirror&&) noexcept;
    bool prepare(const std::unordered_set<uint64_t>& addresses,
        const std::unordered_set<uint64_t>& disabled,
        const std::unordered_map<uint64_t, std::string>& conditions,
        const std::unordered_map<uint64_t, uint32_t>& everyN,
        const std::vector<DocumentBreakpointChange>& changes);
    void commit(std::unordered_set<uint64_t>& addresses,
        std::unordered_set<uint64_t>& disabled,
        std::unordered_map<uint64_t, std::string>& conditions,
        std::unordered_map<uint64_t, uint32_t>& everyN) noexcept;
};
} // namespace ds
