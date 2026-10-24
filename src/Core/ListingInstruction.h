#pragma once
#include "../Disasm/IDisassembler.h"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <type_traits>
#include <vector>

namespace ds {

// A document/image-generation identity deliberately excludes byte revisions:
// a patch at an unrelated address must not retire an analyst's selection. The
// entire decoder configuration is part of the identity, including byte order
// and ISA features. Image replacement and decoder changes retire old records.
struct ListingInstructionScope {
    uint64_t documentId = 0;
    uint64_t imageId = 0;
    DecoderConfig decoder;

    bool operator==(const ListingInstructionScope&) const = default;
};

inline constexpr size_t kListingInstructionSnapshotByteCap = 64u * 1024u;
inline constexpr size_t kListingInstructionRecordCap = 65536;
inline constexpr size_t kListingInstructionRetainedByteCap = 16u * 1024u * 1024u;
// Raw bytes and retained storage are independent limits. A maximum-size JVM
// switch also owns hex text, case records and targets, so allow 2 MiB per row.
inline constexpr size_t kListingInstructionSnapshotStorageCap = 2u * 1024u * 1024u;
inline constexpr size_t kListingInstructionRetainedStorageCap = 64u * 1024u * 1024u;

enum class ListingRetentionError {
    None, Unavailable, SnapshotByteLimit, SnapshotStorageLimit,
    RecordLimit, RawByteLimit, StorageLimit
};
inline const char* ListingRetentionMessage(ListingRetentionError error) {
    switch (error) {
    case ListingRetentionError::None: return "";
    case ListingRetentionError::Unavailable: return "The selected document, decoder or instruction changed or is no longer available.";
    case ListingRetentionError::SnapshotByteLimit: return "The instruction exceeds the 64 KiB snapshot byte limit.";
    case ListingRetentionError::SnapshotStorageLimit: return "The instruction metadata exceeds the 2 MiB snapshot storage limit.";
    case ListingRetentionError::RecordLimit: return "The instruction selection exceeds the 65,536 retained row limit.";
    case ListingRetentionError::RawByteLimit: return "The retained instructions exceed the 16 MiB raw byte limit.";
    case ListingRetentionError::StorageLimit: return "The retained instructions exceed the 64 MiB storage limit.";
    }
    return "The instruction is unavailable.";
}

inline constexpr size_t ListingStorageAdd(size_t a, size_t b) {
    return b > (std::numeric_limits<size_t>::max)() - a
        ? (std::numeric_limits<size_t>::max)() : a + b;
}
inline constexpr size_t ListingStorageMultiply(size_t count, size_t bytes) {
    return bytes && count > (std::numeric_limits<size_t>::max)() / bytes
        ? (std::numeric_limits<size_t>::max)() : count * bytes;
}
inline bool ListingStorageFits(size_t retained, size_t replaced, size_t added, size_t cap) {
    return replaced <= retained && retained - replaced <= cap &&
        added <= cap - (retained - replaced);
}
// Charge actual capacities, including spare vector slots, nested strings and
// terminators. Small-string storage is conservatively charged again. The fixed
// allocation allowance covers ordinary allocator bookkeeping; this is a bound
// on owned storage, not a claim about process working-set or heap fragmentation.
inline constexpr size_t kListingAllocationAllowance = 2u * sizeof(void*);
inline size_t ListingStringStorage(const std::string& value) {
    return ListingStorageAdd(ListingStorageAdd(value.capacity(), 1), kListingAllocationAllowance);
}
inline size_t ListingBufferStorage(size_t capacity, size_t elementBytes) {
    return capacity ? ListingStorageAdd(ListingStorageMultiply(capacity, elementBytes),
                                        kListingAllocationAllowance) : 0;
}
inline size_t ListingInstructionStorageBytes(const Instruction& in) {
    size_t bytes = sizeof(Instruction);
    const auto add = [&](size_t value) { bytes = ListingStorageAdd(bytes, value); };
    add(ListingStringStorage(in.bytes));
    add(ListingStringStorage(in.mnemonic));
    add(ListingStringStorage(in.operands));
    add(ListingStringStorage(in.comment));
    add(ListingBufferStorage(in.prefixes.capacity(), sizeof(InstructionPrefix)));
    add(ListingBufferStorage(in.typedOperands.capacity(), sizeof(TypedOperand)));
    add(ListingBufferStorage(in.registersRead.capacity(), sizeof(std::string)));
    add(ListingBufferStorage(in.registersWritten.capacity(), sizeof(std::string)));
    add(ListingBufferStorage(in.extraTargets.capacity(), sizeof(uint64_t)));
    add(ListingBufferStorage(in.switchInfo.cases.capacity(), sizeof(SwitchCase)));
    // Once the row cannot be admitted, saturate before walking hostile counts.
    const auto exceeded = [&] { return bytes > kListingInstructionSnapshotStorageCap; };
    if (exceeded()) return (std::numeric_limits<size_t>::max)();
    for (const auto& operand : in.typedOperands) {
        add(ListingStringStorage(operand.registerName));
        add(ListingStringStorage(operand.segmentRegister));
        add(ListingStringStorage(operand.baseRegister));
        add(ListingStringStorage(operand.indexRegister));
        if (exceeded()) return (std::numeric_limits<size_t>::max)();
    }
    for (const auto& name : in.registersRead) {
        add(ListingStringStorage(name));
        if (exceeded()) return (std::numeric_limits<size_t>::max)();
    }
    for (const auto& name : in.registersWritten) {
        add(ListingStringStorage(name));
        if (exceeded()) return (std::numeric_limits<size_t>::max)();
    }
    return bytes;
}

// An owned displayed instruction, independent of the page LRU. Raw bytes are
// the authority input; Instruction::bytes is presentation only. Callers still
// validate executable mapping and current code/data classification, then decode
// exactly this start and call matches() before performing an action. Keeping a
// snapshot never proves surrounding instruction boundaries or trace sites.
struct ListingInstructionSnapshot {
    ListingInstructionScope scope;
    Instruction instruction;
    std::vector<uint8_t> bytes;
    ListingRetentionError captureError = ListingRetentionError::None;

    size_t retainedStorageBytes() const {
        return ListingStorageAdd(ListingStorageAdd(sizeof(ListingInstructionSnapshot) - sizeof(Instruction),
            ListingInstructionStorageBytes(instruction)), ListingBufferStorage(bytes.capacity(), sizeof(uint8_t)));
    }
    ListingRetentionError retentionError() const {
        if (captureError != ListingRetentionError::None) return captureError;
        if (instruction.length > kListingInstructionSnapshotByteCap) return ListingRetentionError::SnapshotByteLimit;
        if (retainedStorageBytes() > kListingInstructionSnapshotStorageCap) return ListingRetentionError::SnapshotStorageLimit;
        return IsInstruction(instruction) && bytes.size() == instruction.length
            ? ListingRetentionError::None : ListingRetentionError::Unavailable;
    }

    static bool IsInstruction(const Instruction& in) {
        return in.length != 0 && in.length <= kListingInstructionSnapshotByteCap &&
               in.length - 1 <= (std::numeric_limits<uint64_t>::max)() - in.address &&
               !in.mnemonic.empty() && in.mnemonic != "db" && in.mnemonic != "dw" &&
               in.mnemonic != "dd" && in.mnemonic != "dq";
    }

    static ListingInstructionSnapshot Capture(const ListingInstructionScope& owner,
                                               const Instruction& displayed,
                                               const uint8_t* raw, size_t available) {
        const auto rejected = [](ListingRetentionError error) {
            ListingInstructionSnapshot result;
            result.captureError = error;
            return result;
        };
        if (displayed.length > kListingInstructionSnapshotByteCap) return rejected(ListingRetentionError::SnapshotByteLimit);
        if (!IsInstruction(displayed) || !raw || available < displayed.length) return rejected(ListingRetentionError::Unavailable);
        if (ListingStorageAdd(ListingStorageAdd(sizeof(ListingInstructionSnapshot) - sizeof(Instruction),
                ListingInstructionStorageBytes(displayed)), ListingBufferStorage(displayed.length, sizeof(uint8_t))) >
                kListingInstructionSnapshotStorageCap)
            return rejected(ListingRetentionError::SnapshotStorageLimit);
        ListingInstructionSnapshot result;
        result.scope = owner;
        result.instruction = displayed;
        result.bytes.assign(raw, raw + displayed.length);
        if (result.retainedStorageBytes() > kListingInstructionSnapshotStorageCap)
            return rejected(ListingRetentionError::SnapshotStorageLimit);
        return result;
    }

    bool valid() const {
        return retentionError() == ListingRetentionError::None;
    }

    bool matches(const ListingInstructionScope& owner, const Instruction& decoded,
                 const uint8_t* raw, size_t available) const {
        return valid() && scope == owner && IsInstruction(decoded) &&
               decoded.address == instruction.address &&
               decoded.length == instruction.length && raw &&
               available >= bytes.size() && std::equal(bytes.begin(), bytes.end(), raw);
    }

    bool overlaps(uint64_t address, uint64_t byteCount) const {
        if (!valid() || byteCount == 0) return false;
        // Subtract starts instead of adding exclusive ends so VA 0 and the
        // last representable byte both work, even for a hostile changed span.
        return instruction.address <= address
            ? address - instruction.address < instruction.length
            : instruction.address - address < byteCount;
    }
};

static_assert(std::is_nothrow_move_assignable_v<ListingInstructionSnapshot>);
// Ordered nodes avoid a retained, implementation-dependent hash bucket array.
// Charge the complete value, three tree links, color/alignment and allocator
// bookkeeping. The fixed charge also includes an allocated sentinel node.
using ListingInstructionMap = std::map<uint64_t, ListingInstructionSnapshot>;
inline constexpr size_t kListingInstructionNodeBase =
    sizeof(ListingInstructionMap::value_type) + 6u * sizeof(void*);
inline constexpr size_t kListingInstructionMapStorage =
    sizeof(ListingInstructionMap) + kListingInstructionNodeBase;
inline size_t ListingInstructionNodeStorage(const ListingInstructionSnapshot& snapshot) {
    const size_t storage = snapshot.retainedStorageBytes();
    return storage == (std::numeric_limits<size_t>::max)() ? storage
        : ListingStorageAdd(kListingInstructionNodeBase, storage - sizeof(ListingInstructionSnapshot));
}

// Per-image UI authority for an explicit mutation at a displayed provisional
// instruction start. Decoder proof remains a separate input: accepting one row
// never promotes its page, nearby rows, or trace seeds. `displayedInstruction`
// prevents keyboard actions on data/string rows from manufacturing code.
class ListingBoundaryAuthority {
public:
    bool actionable(uint64_t address, bool decoderProven) const {
        return decoderProven || analyst_.count(address) != 0;
    }
    bool analystAccepted(uint64_t address) const {
        return analyst_.count(address) != 0;
    }
    bool acceptDisplayed(uint64_t address, bool displayedInstruction) {
        const ListingInstructionSnapshot empty;
        const size_t storage = ListingInstructionNodeStorage(empty);
        if (!displayedInstruction || analyst_.size() >= kListingInstructionRecordCap ||
            !ListingStorageFits(retainedStorageBytes_, 0, storage, kListingInstructionRetainedStorageCap))
            return false;
        // Compatibility for address-only callers. Production mutations retain
        // a validated snapshot using the overload below.
        const bool added = analyst_.try_emplace(address).second;
        if (added) { retainedStorageBytes_ += storage; ++revision_; }
        return added;
    }
    bool acceptDisplayed(const ListingInstructionSnapshot& snapshot, ListingRetentionError* failure = nullptr) {
        const auto reject = [&](ListingRetentionError error) { if (failure) *failure = error; return false; };
        if (failure) *failure = ListingRetentionError::None;
        if (!snapshot.valid()) return reject(snapshot.retentionError());
        const uint64_t address = snapshot.instruction.address;
        auto old = analyst_.find(address);
        if (old != analyst_.end() && old->second.matches(snapshot.scope,
                snapshot.instruction, snapshot.bytes.data(), snapshot.bytes.size()))
            return false;
        if (old == analyst_.end() && analyst_.size() >= kListingInstructionRecordCap)
            return reject(ListingRetentionError::RecordLimit);
        const size_t replacedBytes = old == analyst_.end() ? 0 : old->second.bytes.size();
        const size_t replacedStorage = old == analyst_.end() ? 0 : ListingInstructionNodeStorage(old->second);
        if (!ListingStorageFits(retainedBytes_, replacedBytes, snapshot.bytes.size(), kListingInstructionRetainedByteCap))
            return reject(ListingRetentionError::RawByteLimit);
        if (!ListingStorageFits(retainedStorageBytes_, replacedStorage, ListingInstructionNodeStorage(snapshot),
                                kListingInstructionRetainedStorageCap)) return reject(ListingRetentionError::StorageLimit);
        // Fully prepare the copy before replacing an existing accepted record.
        // An allocation failure cannot leave its instruction/bytes half-updated.
        ListingInstructionSnapshot prepared = snapshot;
        const size_t storage = ListingInstructionNodeStorage(prepared);
        if (!prepared.valid()) return reject(prepared.retentionError());
        if (!ListingStorageFits(retainedStorageBytes_, replacedStorage, storage,
                                kListingInstructionRetainedStorageCap)) return reject(ListingRetentionError::StorageLimit);
        if (old == analyst_.end()) analyst_.emplace(address, std::move(prepared));
        else old->second = std::move(prepared);
        retainedBytes_ = retainedBytes_ - replacedBytes + snapshot.bytes.size();
        retainedStorageBytes_ = retainedStorageBytes_ - replacedStorage + storage;
        ++revision_;
        return true;
    }
    const ListingInstructionSnapshot* acceptedSnapshot(uint64_t address) const {
        const auto found = analyst_.find(address);
        return found != analyst_.end() && found->second.valid() ? &found->second : nullptr;
    }
    bool erase(uint64_t address) {
        const auto found = analyst_.find(address);
        if (found == analyst_.end()) return false;
        retainedBytes_ -= found->second.bytes.size();
        retainedStorageBytes_ -= ListingInstructionNodeStorage(found->second);
        analyst_.erase(found);
        ++revision_;
        return true;
    }
    // A whole-image patch-set reconstruction may change disjoint byte spans.
    // Let the owner compare each immutable record with its current mapped bytes
    // and retire only changed records, without rebuilding decoder/page proof.
    // The predicate must not mutate this authority while it is being visited.
    template<class Predicate>
    size_t eraseIf(Predicate&& predicate) {
        size_t removed = 0;
        for (auto it = analyst_.begin(); it != analyst_.end();) {
            if (predicate(static_cast<const ListingInstructionSnapshot&>(it->second))) {
                retainedBytes_ -= it->second.bytes.size();
                retainedStorageBytes_ -= ListingInstructionNodeStorage(it->second);
                it = analyst_.erase(it);
                if (removed == 0) ++revision_;
                ++removed;
            } else {
                ++it;
            }
        }
        return removed;
    }
    size_t invalidateOverlapping(uint64_t address, uint64_t byteCount) {
        if (byteCount == 0) return 0;
        size_t removed = 0;
        for (auto it = analyst_.begin(); it != analyst_.end();) {
            const bool overlaps = it->second.valid()
                ? it->second.overlaps(address, byteCount)
                : it->first >= address && it->first - address < byteCount;
            if (overlaps) {
                retainedBytes_ -= it->second.bytes.size();
                retainedStorageBytes_ -= ListingInstructionNodeStorage(it->second);
                it = analyst_.erase(it);
                ++removed;
            } else {
                ++it;
            }
        }
        if (removed) ++revision_;
        return removed;
    }
    void clear() {
        if (analyst_.empty()) return;
        analyst_.clear();
        retainedBytes_ = 0;
        retainedStorageBytes_ = kListingInstructionMapStorage;
        ++revision_;
    }
    size_t size() const { return analyst_.size(); }
    size_t retainedBytes() const { return retainedBytes_; }
    size_t retainedStorageBytes() const { return retainedStorageBytes_; }
    uint64_t revision() const { return revision_; }

private:
    ListingInstructionMap analyst_;
    size_t retainedBytes_ = 0;
    size_t retainedStorageBytes_ = kListingInstructionMapStorage;
    uint64_t revision_ = 0;
};


} // namespace ds
