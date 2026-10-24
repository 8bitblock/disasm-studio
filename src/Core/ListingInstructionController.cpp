#include "ListingInstructionController.h"

namespace ds {

bool ListingInstructionController::owns(const ListingInstructionSnapshot& snapshot) const {
    return scopeBound_ && snapshot.valid() && snapshot.scope == scope_;
}

void ListingInstructionController::selectionChanged() {
    ++selectionRevision_;
    checkedIdentity_.reset();
    std::vector<ImageVA>().swap(checkedAddresses_);
    checked_ = {};
}

void ListingInstructionController::bindScope(const ListingInstructionScope& scope) {
    if (scopeBound_ && scope_ == scope) return;
    clear();
    scope_ = scope;
    scopeBound_ = scope.documentId != 0 && scope.imageId != 0;
}

void ListingInstructionController::clear() {
    authority_.clear();
    selected_.clear();
    selectedBytes_ = 0;
    selectedStorageBytes_ = kListingInstructionMapStorage;
    cursor_ = {};
    scopeBound_ = false;
    retentionError_ = ListingRetentionError::None;
    selectionChanged();
}

void ListingInstructionController::clearSelection() {
    selected_.clear();
    selectedBytes_ = 0;
    selectedStorageBytes_ = kListingInstructionMapStorage;
    selectionChanged();
}

void ListingInstructionController::clearAuthority() {
    authority_.clear();
    checkedIdentity_.reset();
}

void ListingInstructionController::clearCursor() {
    cursor_ = {};
    selectionChanged();
}

void ListingInstructionController::deselect(ImageVA address) {
    const auto found = selected_.find(address.value());
    if (found == selected_.end()) return;
    selectedBytes_ -= found->second.bytes.size();
    selectedStorageBytes_ -= ListingInstructionNodeStorage(found->second);
    selected_.erase(found);
    selectionChanged();
}

void ListingInstructionController::pruneSelection(std::span<const ImageVA> selected) {
    std::unordered_set<uint64_t> keep;
    keep.reserve(std::min(selected.size(), kListingInstructionRecordCap));
    for (const auto address : selected.first(std::min(selected.size(), kListingInstructionRecordCap))) {
        keep.insert(address.value());
    }
    for (auto it = selected_.begin(); it != selected_.end();) {
        if (!keep.count(it->first)) {
            selectedBytes_ -= it->second.bytes.size();
            selectedStorageBytes_ -= ListingInstructionNodeStorage(it->second);
            it = selected_.erase(it);
        } else ++it;
    }
    // A new UI selection may contain uncaptured addresses even if the retained
    // subset did not change; its cached validation must still be retired.
    selectionChanged();
}

std::vector<ImageVA> ListingInstructionController::retainedSelectionInRange(
        ImageVA first, ImageVA last) const {
    const uint64_t lo = std::min(first.value(), last.value());
    const uint64_t hi = std::max(first.value(), last.value());
    std::vector<ImageVA> result;
    for (const auto& [address, snapshot] : selected_)
        if (address >= lo && address <= hi) result.emplace_back(address);
    return result;
}

bool ListingInstructionController::retainSelected(const ListingInstructionSnapshot& snapshot) {
    retentionError_ = ListingRetentionError::None;
    if (!snapshot.valid()) return rejectRetention(snapshot.retentionError());
    if (!owns(snapshot)) return rejectRetention(ListingRetentionError::Unavailable);
    const uint64_t address = snapshot.instruction.address;
    const auto found = selected_.find(address);
    const size_t prior = found == selected_.end() ? 0 : found->second.bytes.size();
    const size_t priorStorage = found == selected_.end() ? 0 : ListingInstructionNodeStorage(found->second);
    if (found == selected_.end() && selected_.size() >= kListingInstructionRecordCap)
        return rejectRetention(ListingRetentionError::RecordLimit);
    if (!ListingStorageFits(selectedBytes_, prior, snapshot.bytes.size(), kListingInstructionRetainedByteCap))
        return rejectRetention(ListingRetentionError::RawByteLimit);
    if (!ListingStorageFits(selectedStorageBytes_, priorStorage, ListingInstructionNodeStorage(snapshot),
                            kListingInstructionRetainedStorageCap)) return rejectRetention(ListingRetentionError::StorageLimit);
    // Allocate/copy before changing accounting. Failure leaves the old record.
    ListingInstructionSnapshot prepared = snapshot;
    const size_t storage = ListingInstructionNodeStorage(prepared);
    if (!prepared.valid()) return rejectRetention(prepared.retentionError());
    if (!ListingStorageFits(selectedStorageBytes_, priorStorage, storage,
                            kListingInstructionRetainedStorageCap)) return rejectRetention(ListingRetentionError::StorageLimit);
    if (found == selected_.end()) selected_.emplace(address, std::move(prepared));
    else found->second = std::move(prepared);
    selectedBytes_ = selectedBytes_ - prior + snapshot.bytes.size();
    selectedStorageBytes_ = selectedStorageBytes_ - priorStorage + storage;
    selectionChanged();
    return true;
}

bool ListingInstructionController::retainCursor(const ListingInstructionSnapshot& snapshot) {
    retentionError_ = ListingRetentionError::None;
    if (!snapshot.valid()) return rejectRetention(snapshot.retentionError());
    if (!owns(snapshot)) return rejectRetention(ListingRetentionError::Unavailable);
    ListingInstructionSnapshot prepared = snapshot;
    if (!prepared.valid()) return rejectRetention(prepared.retentionError());
    cursor_ = std::move(prepared);
    selectionChanged();
    return true;
}

const ListingInstructionSnapshot* ListingInstructionController::selectedSnapshot(ImageVA address) const {
    const auto found = selected_.find(address.value());
    return found == selected_.end() ? nullptr : &found->second;
}

const ListingInstructionSnapshot* ListingInstructionController::cursorSnapshot() const {
    return owns(cursor_) ? &cursor_ : nullptr;
}

const ListingInstructionSnapshot* ListingInstructionController::acceptedSnapshot(ImageVA address) const {
    return authority_.acceptedSnapshot(address.value());
}

bool ListingInstructionController::analystAccepted(ImageVA address) const {
    return scopeBound_ && authority_.analystAccepted(address.value());
}

bool ListingInstructionController::actionable(ImageVA address, bool decoderProven) const {
    return scopeBound_ && authority_.actionable(address.value(), decoderProven);
}

bool ListingInstructionController::validateAction(ImageVA address, bool selected,
        std::optional<ImageVA> cursor, const ListingInstructionSnapshot* displayed,
        const ListingInstructionObservation& current,
        ListingInstructionSnapshot& validated, std::string& error) const {
    error.clear();
    if (!current.error.empty()) { error.assign(current.error, 0, 4096); return false; }
    if (!owns(current.snapshot) || current.snapshot.instruction.address != address.value()) {
        error = ListingRetentionMessage(current.snapshot.valid() ? ListingRetentionError::Unavailable : current.snapshot.retentionError());
        return false;
    }
    const auto* record = selected ? selectedSnapshot(address) : nullptr;
    if (!record && cursor && *cursor == address && cursor_.instruction.address == address.value())
        record = cursorSnapshot();
    if (!record) record = displayed;
    const auto& observed = current.snapshot;
    if (!record || !record->matches(scope_, observed.instruction, observed.bytes.data(), observed.bytes.size())) {
        if (record && record->retentionError() != ListingRetentionError::None) {
            error = ListingRetentionMessage(record->retentionError());
            return false;
        }
        if (!record && retentionError_ != ListingRetentionError::None) {
            error = ListingRetentionMessage(retentionError_);
            return false;
        }
        error = record ? "The selected instruction changed. Select its current row again."
                       : "Select a decoded instruction row first; this address has no retained instruction.";
        return false;
    }
    ListingInstructionSnapshot prepared = observed;
    if (!prepared.valid()) { error = "The instruction exceeds its retained storage limit."; return false; }
    validated = std::move(prepared);
    return true;
}

bool ListingInstructionController::acceptValidated(const ListingInstructionSnapshot& current, std::string& error) {
    error.clear();
    retentionError_ = ListingRetentionError::None;
    if (!owns(current)) {
        retentionError_ = current.valid() ? ListingRetentionError::Unavailable : current.retentionError();
        error = ListingRetentionMessage(retentionError_);
        return false;
    }
    (void)authority_.acceptDisplayed(current, &retentionError_);
    const auto* accepted = authority_.acceptedSnapshot(current.instruction.address);
    if (accepted && accepted->matches(scope_, current.instruction, current.bytes.data(), current.bytes.size())) return true;
    error = ListingRetentionMessage(retentionError_ == ListingRetentionError::None ? ListingRetentionError::StorageLimit : retentionError_);
    return false;
}

bool ListingInstructionController::validateBoundary(ImageVA address,
        const ListingInstructionObservation& current, bool decoderProven, std::string& error) {
    error.clear();
    if (!current.error.empty()) { error.assign(current.error, 0, 4096); return false; }
    if (!owns(current.snapshot) || current.snapshot.instruction.address != address.value()) {
        error = ListingRetentionMessage(current.snapshot.valid() ? ListingRetentionError::Unavailable : current.snapshot.retentionError());
        return false;
    }
    const auto* accepted = authority_.acceptedSnapshot(address.value());
    if (accepted) {
        const auto& observed = current.snapshot;
        if (accepted->matches(scope_, observed.instruction, observed.bytes.data(), observed.bytes.size())) return true;
        authority_.erase(address.value());
        error = "The accepted instruction changed. Select it again to accept its current start.";
        return false;
    }
    if (decoderProven) return true;
    error = "Awaiting instruction boundary validation; select the row and set its breakpoint to accept it.";
    return false;
}

void ListingInstructionController::replaceAfterPatch(const ListingInstructionObservation& current,
        bool selected, bool cursor) {
    if (!current.error.empty() || !owns(current.snapshot)) return;
    std::string ignored;
    (void)acceptValidated(current.snapshot, ignored);
    if (selected) (void)retainSelected(current.snapshot);
    if (cursor) (void)retainCursor(current.snapshot);
}

void ListingInstructionController::invalidateSpan(ImageVA address, uint64_t bytes) {
    authority_.invalidateOverlapping(address.value(), bytes);
    checkedIdentity_.reset();
}

void ListingInstructionController::reconcileBytes(
        const std::function<std::span<const uint8_t>(ImageVA)>& read) {
    authority_.eraseIf([&](const ListingInstructionSnapshot& snapshot) {
        const auto current = read(ImageVA{snapshot.instruction.address});
        return !snapshot.matches(scope_, snapshot.instruction, current.data(), current.size());
    });
    checkedIdentity_.reset();
}

namespace {
constexpr size_t kCheckedSelectionErrorCap = 4096;

size_t checkedSelectionStorage(const CheckedListingSelection& result,
        const std::vector<ImageVA>& addresses) {
    size_t bytes = ListingStorageAdd(sizeof(result) + sizeof(addresses), ListingStringStorage(result.error));
    bytes = ListingStorageAdd(bytes, ListingBufferStorage(addresses.capacity(), sizeof(ImageVA)));
    bytes = ListingStorageAdd(bytes, ListingBufferStorage(result.instructions.capacity(), sizeof(Instruction)));
    for (const auto& instruction : result.instructions) {
        const size_t storage = ListingInstructionStorageBytes(instruction);
        if (storage == (std::numeric_limits<size_t>::max)()) return storage;
        bytes = ListingStorageAdd(bytes, storage - sizeof(Instruction));
    }
    return bytes;
}
}

size_t ListingInstructionController::checkedStorageBytes() const {
    return checkedSelectionStorage(checked_, checkedAddresses_);
}

const CheckedListingSelection& ListingInstructionController::checkSelection(
        const ListingSelectionIdentity& identity, std::span<const ImageVA> addresses,
        const std::function<bool(ImageVA, Instruction&, std::string&)>& validate,
        const std::function<bool(uint32_t)>& canNop) {
    // Refused input must not become an owned cache key. In particular, do not
    // copy a caller's oversized span after detecting that it exceeds the cap.
    if (!scopeBound_ || identity.scope != scope_ || addresses.size() > kListingInstructionRecordCap) {
        checkedIdentity_.reset();
        std::vector<ImageVA>().swap(checkedAddresses_);
        checked_ = {};
        checked_.error = ListingRetentionMessage(scopeBound_ && identity.scope == scope_
            ? ListingRetentionError::RecordLimit : ListingRetentionError::Unavailable);
        return checked_;
    }
    if (checkedIdentity_ && *checkedIdentity_ == identity &&
        checkedSelectionRevision_ == selectionRevision_ &&
        std::equal(addresses.begin(), addresses.end(), checkedAddresses_.begin(), checkedAddresses_.end())) return checked_;
    CheckedListingSelection prepared;
    prepared.canNop = true;
    std::vector<ImageVA> ownedAddresses(addresses.begin(), addresses.end());
    // Reserve once, with a bounded count, so capacity growth cannot invalidate
    // the running accounting. Recheck actual capacity before retaining outputs.
    const size_t vectorStorage = ListingBufferStorage(addresses.size(), sizeof(Instruction));
    const size_t errorAllowance = kCheckedSelectionErrorCap + kListingAllocationAllowance + 1;
    size_t storage = checkedSelectionStorage(prepared, ownedAddresses);
    if (ListingStorageAdd(ListingStorageAdd(storage, vectorStorage), errorAllowance) <=
            kListingInstructionRetainedStorageCap) {
        prepared.instructions.reserve(addresses.size());
        storage = ListingStorageAdd(checkedSelectionStorage(prepared, ownedAddresses), errorAllowance);
    } else storage = (std::numeric_limits<size_t>::max)();
    size_t rawBytes = 0;
    if (storage > kListingInstructionRetainedStorageCap) {
        prepared.error = ListingRetentionMessage(ListingRetentionError::StorageLimit);
    } else for (const auto address : addresses) {
        Instruction instruction;
        const bool valid = validate(address, instruction, prepared.error);
        if (!valid || !prepared.error.empty()) {
            if (prepared.error.empty()) prepared.error = "The selected instruction is unavailable.";
            break;
        }
        if (!ListingInstructionSnapshot::IsInstruction(instruction) || instruction.address != address.value()) {
            prepared.error = "The selected instruction identity changed.";
            break;
        }
        const size_t instructionStorage = ListingInstructionStorageBytes(instruction);
        if (instructionStorage > kListingInstructionSnapshotStorageCap) {
            prepared.error = ListingRetentionMessage(ListingRetentionError::SnapshotStorageLimit);
            break;
        }
        if (!ListingStorageFits(rawBytes, 0, instruction.length, kListingInstructionRetainedByteCap)) {
            prepared.error = ListingRetentionMessage(ListingRetentionError::RawByteLimit);
            break;
        }
        if (!ListingStorageFits(storage, 0, instructionStorage - sizeof(Instruction),
                                kListingInstructionRetainedStorageCap)) {
            prepared.error = ListingRetentionMessage(ListingRetentionError::StorageLimit);
            break;
        }
        storage += instructionStorage - sizeof(Instruction);
        rawBytes += instruction.length;
        prepared.canNop &= canNop(instruction.length);
        prepared.instructions.push_back(std::move(instruction));
    }
    if (!prepared.error.empty()) prepared.canNop = false;
    // A failing adapter can provide arbitrary text or spare capacity. Retain
    // only a bounded fresh error string, including on otherwise small results.
    if (prepared.error.capacity() > kCheckedSelectionErrorCap) {
        std::string bounded(prepared.error.data(), std::min(prepared.error.size(), kCheckedSelectionErrorCap));
        prepared.error.swap(bounded);
    }
    if (checkedSelectionStorage(prepared, ownedAddresses) > kListingInstructionRetainedStorageCap) {
        prepared = {};
        prepared.error = ListingRetentionMessage(ListingRetentionError::StorageLimit);
        std::vector<ImageVA>().swap(ownedAddresses);
    }
    checked_ = std::move(prepared);
    checkedAddresses_ = std::move(ownedAddresses);
    checkedIdentity_ = identity;
    checkedSelectionRevision_ = selectionRevision_;
    return checked_;
}

} // namespace ds
