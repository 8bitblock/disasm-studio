#pragma once

#include "AddressTypes.h"
#include "DebugTargetIdentity.h"

#include <algorithm>
#include <cstddef>
#include <variant>
#include <vector>

namespace ds {

struct DocumentId {
    uint64_t value = 0;
    friend bool operator==(DocumentId, DocumentId) = default;
    explicit operator bool() const { return value != 0; }
};

enum class DocumentView : uint8_t {
    Assembly = 0, Pseudocode, Hex, Graph, CallGraph, LiveAssembly, Overview,
};
enum class DocumentAddressSpace : uint8_t { File = 0, Live, FileOffset };

// A location's space is derived from its typed address and cannot drift from
// it. Only LIVE locations retain a session. Missing locations use monostate;
// an address at zero remains valid. View selection is presentation state.
class DocumentLocation {
    struct Live {
        RuntimeVA address;
        DebugTargetIdentity owner;
        friend bool operator==(const Live& a, const Live& b) {
            return a.address == b.address && a.owner.pid == b.owner.pid &&
                   a.owner.sessionGeneration == b.owner.sessionGeneration;
        }
    };
    std::variant<std::monostate, ImageVA, FileOffset, Live> location_;
public:
    DocumentView view = DocumentView::Assembly;

    DocumentLocation() = default;
    DocumentLocation(ImageVA address, DocumentView representation = DocumentView::Assembly)
        : location_(address), view(representation) {}
    DocumentLocation(FileOffset offset, DocumentView representation = DocumentView::Hex)
        : location_(offset), view(representation) {}
    DocumentLocation(RuntimeVA address, DebugTargetIdentity owner,
                     DocumentView representation = DocumentView::LiveAssembly)
        : view(representation) {
        if (owner.valid()) location_ = Live{address, owner};
    }

    bool valid() const noexcept { return location_.index() != 0; }
    DocumentAddressSpace addressSpace() const noexcept {
        if (std::holds_alternative<Live>(location_)) return DocumentAddressSpace::Live;
        if (std::holds_alternative<FileOffset>(location_)) return DocumentAddressSpace::FileOffset;
        return DocumentAddressSpace::File;
    }
    uint64_t va() const noexcept {
        if (const auto* a = std::get_if<ImageVA>(&location_)) return a->value();
        if (const auto* a = std::get_if<FileOffset>(&location_)) return a->value();
        if (const auto* a = std::get_if<Live>(&location_)) return a->address.value();
        return 0;
    }
    DebugTargetIdentity target() const noexcept {
        const auto* live = std::get_if<Live>(&location_);
        return live ? live->owner : DebugTargetIdentity{};
    }
    friend bool operator==(const DocumentLocation&, const DocumentLocation&) = default;
};

// A dependency-light workflow controller: no app, rendering, decoder or image
// workers are required to exercise history and session retirement.
class DocumentNavigation {
public:
    static constexpr size_t kHistoryLimit = 512;
    const DocumentLocation& current() const { return current_; }
    const std::vector<DocumentLocation>& backStack() const { return back_; }
    const std::vector<DocumentLocation>& forwardStack() const { return forward_; }

    void navigateTo(ImageVA address, DocumentView view = DocumentView::Assembly) {
        navigateTo(DocumentLocation{address, view});
    }
    void navigateTo(FileOffset offset, DocumentView view = DocumentView::Hex) {
        navigateTo(DocumentLocation{offset, view});
    }
    void navigateTo(RuntimeVA address, DebugTargetIdentity owner,
                    DocumentView view = DocumentView::LiveAssembly) {
        navigateTo(DocumentLocation{address, owner, view});
    }
    void navigateTo(DocumentLocation next) {
        if (!next.valid() || current_ == next) return;
        pushBounded(back_, current_);
        current_ = next;
        forward_.clear();
    }
    // Selection/view changes replace the anchor without creating a jump or
    // discarding the forward branch. An empty value explicitly clears it.
    void replaceCurrent(DocumentLocation location) { current_ = location; }
    void retireLiveLocations(DebugTargetIdentity keep = {}) {
        auto retired = [&](const DocumentLocation& location) {
            return location.addressSpace() == DocumentAddressSpace::Live &&
                   !DebugTargetIdentityMatches(location.target(), keep);
        };
        std::erase_if(back_, retired);
        std::erase_if(forward_, retired);
        if (retired(current_)) {
            current_ = {};
            if (!back_.empty()) { current_ = back_.back(); back_.pop_back(); }
        }
    }
    bool goBack() {
        if (back_.empty()) return false;
        pushBounded(forward_, current_);
        current_ = back_.back(); back_.pop_back();
        return true;
    }
    bool goForward() {
        if (forward_.empty()) return false;
        pushBounded(back_, current_);
        current_ = forward_.back(); forward_.pop_back();
        return true;
    }
    void clear() { current_ = {}; back_.clear(); forward_.clear(); }

private:
    static void pushBounded(std::vector<DocumentLocation>& stack, const DocumentLocation& location) {
        if (!location.valid()) return;
        if (stack.size() >= kHistoryLimit) stack.erase(stack.begin());
        stack.push_back(location);
    }
    DocumentLocation current_;
    std::vector<DocumentLocation> back_, forward_;
};

} // namespace ds
