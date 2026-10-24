#pragma once

#include "AddressTypes.h"
#include "ListingInstruction.h"
#include <functional>
#include <optional>
#include <span>
#include <unordered_set>

namespace ds {

// The adapter supplies current executable/classification-checked decoding and
// bytes synchronously. The controller never retains the adapter or its storage.
// A failed/partial read is an invalid snapshot, never a zero-filled instruction.
struct ListingInstructionObservation {
    ListingInstructionSnapshot snapshot;
    std::string error;
};
using ListingInstructionObserver =
    std::function<ListingInstructionObservation(ImageVA)>;

struct ListingSelectionIdentity {
    uint64_t imageRevision = 0;
    uint64_t topologyGeneration = 0;
    uint64_t classificationRevision = 0;
    uint64_t functionsGeneration = 0;
    bool classificationPending = false;
    ListingInstructionScope scope;
    bool operator==(const ListingSelectionIdentity&) const = default;
};

struct CheckedListingSelection {
    std::vector<Instruction> instructions;
    std::string error;
    bool canNop = false;
};

// Owns retained instruction choices and their mutation authority. It owns no UI,
// image, decoder, service or live-debugger reference. Accepting one displayed
// start never changes decoder proof or grants trace authority to surrounding rows.
class ListingInstructionController {
public:
    void bindScope(const ListingInstructionScope& scope);
    void clear();
    void clearAuthority();
    void clearSelection();
    void deselect(ImageVA address);
    void pruneSelection(std::span<const ImageVA> selected);
    std::vector<ImageVA> retainedSelectionInRange(ImageVA first, ImageVA last) const;
    bool retainSelected(const ListingInstructionSnapshot& snapshot);
    bool retainCursor(const ListingInstructionSnapshot& snapshot);
    void clearCursor();

    const ListingInstructionSnapshot* selectedSnapshot(ImageVA address) const;
    const ListingInstructionSnapshot* cursorSnapshot() const;
    const ListingInstructionSnapshot* acceptedSnapshot(ImageVA address) const;
    size_t selectedCount() const { return selected_.size(); }
    size_t selectedRawBytes() const { return selectedBytes_; }
    size_t selectedStorageBytes() const { return selectedStorageBytes_; }
    size_t authorityStorageBytes() const { return authority_.retainedStorageBytes(); }
    size_t cursorStorageBytes() const { return cursor_.retainedStorageBytes(); }
    size_t checkedStorageBytes() const;
    ListingRetentionError lastRetentionError() const { return retentionError_; }
    uint64_t selectionRevision() const { return selectionRevision_; }
    uint64_t authorityRevision() const { return authority_.revision(); }
    bool analystAccepted(ImageVA address) const;
    bool actionable(ImageVA address, bool decoderProven) const;

    bool validateAction(ImageVA address, bool selected,
        std::optional<ImageVA> cursor, const ListingInstructionSnapshot* displayed,
        const ListingInstructionObservation& current,
        ListingInstructionSnapshot& validated, std::string& error) const;
    bool acceptValidated(const ListingInstructionSnapshot& current, std::string& error);
    bool validateBoundary(ImageVA address, const ListingInstructionObservation& current,
        bool decoderProven, std::string& error);
    void replaceAfterPatch(const ListingInstructionObservation& current,
        bool selected, bool cursor);
    void invalidateSpan(ImageVA address, uint64_t bytes);
    void reconcileBytes(const std::function<std::span<const uint8_t>(ImageVA)>& read);

    // Exact structured key and complete address sequence, not a hash used as
    // proof. The observer must include current classification and raw bytes.
    const CheckedListingSelection& checkSelection(const ListingSelectionIdentity& identity,
        std::span<const ImageVA> addresses,
        const std::function<bool(ImageVA, Instruction&, std::string&)>& validate,
        const std::function<bool(uint32_t)>& canNop);

private:
    void selectionChanged();
    bool owns(const ListingInstructionSnapshot& snapshot) const;
    bool rejectRetention(ListingRetentionError error) { retentionError_ = error; return false; }
    ListingInstructionScope scope_{};
    bool scopeBound_ = false;
    ListingBoundaryAuthority authority_;
    ListingInstructionMap selected_;
    ListingInstructionSnapshot cursor_;
    size_t selectedBytes_ = 0;
    size_t selectedStorageBytes_ = kListingInstructionMapStorage;
    ListingRetentionError retentionError_ = ListingRetentionError::None;
    uint64_t selectionRevision_ = 0;
    std::optional<ListingSelectionIdentity> checkedIdentity_;
    uint64_t checkedSelectionRevision_ = 0;
    std::vector<ImageVA> checkedAddresses_;
    CheckedListingSelection checked_;
};

} // namespace ds
