#include "Core/ListingInstructionController.h"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <new>

static int failAllocationAfter = -1;
static size_t largestAllocation = 0;
void* operator new(size_t bytes) {
    largestAllocation = (std::max)(largestAllocation, bytes);
    if (failAllocationAfter == 0) throw std::bad_alloc();
    if (failAllocationAfter > 0) --failAllocationAfter;
    if (void* memory = std::malloc(bytes ? bytes : 1)) return memory;
    throw std::bad_alloc();
}
void* operator new[](size_t bytes) { return ::operator new(bytes); }
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete[](void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, size_t) noexcept { std::free(memory); }
void operator delete[](void* memory, size_t) noexcept { std::free(memory); }

using namespace ds;

static ListingInstructionSnapshot captured(const ListingInstructionScope& scope,
        uint64_t address, std::initializer_list<uint8_t> bytes) {
    const std::vector<uint8_t> image(bytes);
    Instruction instruction;
    instruction.address = address;
    instruction.length = static_cast<uint32_t>(image.size());
    instruction.mnemonic = "mov";
    return ListingInstructionSnapshot::Capture(scope, instruction, image.data(), image.size());
}

static void storageAndFailureChecks(const ListingInstructionScope& scope) {
    const size_t maximum = (std::numeric_limits<size_t>::max)();
    assert(ListingStorageAdd(maximum - 1, 2) == maximum);
    assert(ListingStorageMultiply(maximum, 2) == maximum);
    assert(!ListingStorageFits(10, 11, 0, 100));
    assert(!ListingStorageFits(10, 0, maximum, 100));

    auto small = captured(scope, 0, {0x90});
    auto oversized = small;
    oversized.instruction.comment.reserve(kListingInstructionSnapshotStorageCap + 1);
    // A tiny size with hostile spare capacity is refused before any deep copy.
    failAllocationAfter = 0;
    auto refused = ListingInstructionSnapshot::Capture(scope, oversized.instruction,
        oversized.bytes.data(), oversized.bytes.size());
    failAllocationAfter = -1;
    assert(!refused.valid());
    assert(refused.retentionError() == ListingRetentionError::SnapshotStorageLimit);

    Instruction metadata = small.instruction;
    metadata.bytes.reserve(1000); metadata.mnemonic.reserve(1000);
    metadata.operands.reserve(1000); metadata.comment.reserve(1000);
    metadata.prefixes.reserve(1000); metadata.typedOperands.reserve(20);
    metadata.typedOperands.resize(1);
    metadata.typedOperands[0].registerName.reserve(1000);
    metadata.typedOperands[0].segmentRegister.reserve(1000);
    metadata.typedOperands[0].baseRegister.reserve(1000);
    metadata.typedOperands[0].indexRegister.reserve(1000);
    metadata.registersRead.reserve(20); metadata.registersRead.resize(1);
    metadata.registersWritten.reserve(20); metadata.registersWritten.resize(1);
    metadata.registersRead[0].reserve(1000); metadata.registersWritten[0].reserve(1000);
    metadata.extraTargets.reserve(1000); metadata.switchInfo.cases.reserve(1000);
    const size_t capacities = metadata.bytes.capacity() + metadata.mnemonic.capacity() +
        metadata.operands.capacity() + metadata.comment.capacity() + metadata.prefixes.capacity() +
        metadata.typedOperands.capacity() * sizeof(TypedOperand) +
        metadata.typedOperands[0].registerName.capacity() + metadata.typedOperands[0].segmentRegister.capacity() +
        metadata.typedOperands[0].baseRegister.capacity() + metadata.typedOperands[0].indexRegister.capacity() +
        (metadata.registersRead.capacity() + metadata.registersWritten.capacity()) * sizeof(std::string) +
        metadata.registersRead[0].capacity() + metadata.registersWritten[0].capacity() +
        metadata.extraTargets.capacity() * sizeof(uint64_t) + metadata.switchInfo.cases.capacity() * sizeof(SwitchCase);
    assert(ListingInstructionStorageBytes(metadata) >= sizeof(Instruction) + capacities);
    assert(ListingInstructionStorageBytes(metadata) < kListingInstructionSnapshotStorageCap);
    auto spareBytes = small;
    spareBytes.bytes.reserve(kListingInstructionSnapshotStorageCap + 1);
    assert(!spareBytes.valid());

    ListingInstructionController controller;
    controller.bindScope(scope);
    assert(controller.retainSelected(small));
    assert(controller.retainCursor(small));
    std::string error;
    assert(controller.acceptValidated(small, error));
    const auto revision = controller.selectionRevision();
    const auto storage = controller.selectedStorageBytes();
    assert(!controller.retainSelected(oversized));
    assert(controller.lastRetentionError() == ListingRetentionError::SnapshotStorageLimit);
    assert(!controller.retainCursor(refused));
    assert(!controller.acceptValidated(refused, error));
    assert(error.find("2 MiB") != std::string::npos);
    assert(controller.selectionRevision() == revision && controller.selectedStorageBytes() == storage);
    assert(controller.cursorSnapshot()->bytes == small.bytes);
    assert(controller.acceptedSnapshot(ImageVA{0})->bytes == small.bytes);
    ListingInstructionSnapshot validated;
    assert(!controller.validateAction(ImageVA{0}, true, ImageVA{0}, &small,
        {small, "partial decode"}, validated, error));
    assert(error == "partial decode");
    assert(!controller.validateBoundary(ImageVA{0}, {small, "partial decode"}, true, error));
    const auto replacement = captured(scope, 0, {0xcc});
    controller.replaceAfterPatch({replacement, "partial decode"}, true, true);
    assert(controller.selectedSnapshot(ImageVA{0})->bytes == small.bytes);
    assert(controller.cursorSnapshot()->bytes == small.bytes);
    assert(controller.acceptedSnapshot(ImageVA{0})->bytes == small.bytes);

    // Validation must not adopt a new owner merely because a displayed fallback
    // was freshly stamped with that owner. Only explicit lifecycle/selection
    // rebinding can replace the controller's established evidence scope.
    std::array<ListingInstructionScope, 3> changedScopes{scope, scope, scope};
    ++changedScopes[0].documentId;
    ++changedScopes[1].imageId;
    changedScopes[2].decoder.features.armV8 = !scope.decoder.features.armV8;
    const auto ownedRevision = controller.selectionRevision();
    for (const auto& changedScope : changedScopes) {
        const auto fresh = captured(changedScope, 0, {0x90});
        assert(!controller.validateAction(ImageVA{0}, false, std::nullopt, &fresh,
            {fresh, {}}, validated, error));
        assert(error.find("changed") != std::string::npos);
        assert(!controller.validateBoundary(ImageVA{0}, {fresh, {}}, true, error));
        assert(!controller.acceptValidated(fresh, error));
        assert(controller.selectionRevision() == ownedRevision);
        assert(controller.selectedSnapshot(ImageVA{0})->scope == scope);
        assert(controller.acceptedSnapshot(ImageVA{0})->scope == scope);
    }

    // A full 64 KiB JVM table plus realistic case/target/hex metadata remains
    // representable; the byte cap is not an accidental metadata cap.
    Instruction jvm;
    jvm.length = static_cast<uint32_t>(kListingInstructionSnapshotByteCap);
    jvm.mnemonic = "tableswitch";
    jvm.bytes.assign(jvm.length * 3u - 1u, '0');
    jvm.switchInfo.cases.resize((jvm.length - 16u) / 4u);
    jvm.extraTargets.resize(jvm.switchInfo.cases.size());
    std::vector<uint8_t> raw(jvm.length);
    auto largeJvm = ListingInstructionSnapshot::Capture(scope, jvm, raw.data(), raw.size());
    assert(largeJvm.valid() && largeJvm.retainedStorageBytes() < kListingInstructionSnapshotStorageCap);
    assert(controller.retainSelected(largeJvm));
    assert(controller.retainCursor(largeJvm));
    assert(controller.acceptValidated(largeJvm, error));
    assert(controller.cursorStorageBytes() <= kListingInstructionSnapshotStorageCap);

    // Exercise every allocation in accepted-record preparation. A failed copy
    // must preserve the old machine instruction, raw bytes, counters and epoch.
    auto rich = replacement;
    rich.instruction.comment.assign(4000, 'x');
    rich.instruction.operands.assign(200, 'y');
    rich.instruction.typedOperands.resize(1);
    rich.instruction.typedOperands[0].registerName.assign(100, 'r');
    rich.instruction.switchInfo.cases.resize(50);
    bool completed = false;
    int rejectedCopies = 0;
    for (int allocation = 0; allocation != 64; ++allocation) {
        ListingBoundaryAuthority authority;
        assert(authority.acceptDisplayed(small));
        const auto beforeRevision = authority.revision();
        const auto beforeStorage = authority.retainedStorageBytes();
        bool failed = false;
        failAllocationAfter = allocation;
        try { completed = authority.acceptDisplayed(rich); }
        catch (const std::bad_alloc&) { failed = true; }
        failAllocationAfter = -1;
        if (!failed) { assert(completed); break; }
        ++rejectedCopies;
        assert(authority.acceptedSnapshot(0)->bytes == small.bytes);
        assert(authority.acceptedSnapshot(0)->instruction.comment.empty());
        assert(authority.retainedBytes() == 1 && authority.retainedStorageBytes() == beforeStorage);
        assert(authority.revision() == beforeRevision);
    }
    assert(completed && rejectedCopies >= 5);

    // Metadata alone fills each storage domain long before its raw-byte limit.
    controller.clear(); controller.bindScope(scope);
    auto heavy = small;
    heavy.instruction.comment.assign(1024u * 1024u, 'm');
    size_t retained = 0;
    for (; retained != 100; ++retained) {
        heavy.instruction.address = retained;
        if (!controller.retainSelected(heavy)) break;
        assert(controller.acceptValidated(heavy, error));
    }
    assert(retained > 1 && retained < 100);
    assert(controller.lastRetentionError() == ListingRetentionError::StorageLimit);
    assert(controller.selectedRawBytes() == retained && retained < kListingInstructionRetainedByteCap);
    assert(controller.selectedStorageBytes() <= kListingInstructionRetainedStorageCap);
    assert(!controller.acceptValidated(heavy, error));
    assert(error.find("64 MiB") != std::string::npos);
    assert(controller.authorityStorageBytes() <= kListingInstructionRetainedStorageCap);
    const auto firstStorage = ListingInstructionNodeStorage(*controller.selectedSnapshot(ImageVA{0}));
    const auto beforeDeselect = controller.selectedStorageBytes();
    controller.deselect(ImageVA{0});
    assert(controller.selectedStorageBytes() == beforeDeselect - firstStorage);
    controller.clearSelection(); controller.clearAuthority();
    assert(controller.selectedStorageBytes() == kListingInstructionMapStorage);
    assert(controller.authorityStorageBytes() == kListingInstructionMapStorage);

    std::vector<ImageVA> addresses;
    for (uint64_t i = 0; i != 100; ++i) addresses.emplace_back(i);
    ListingSelectionIdentity identity{1, 2, 3, 4, false, scope};
    const auto nop = [](uint32_t) { return true; };
    const auto heavyDecoder = [&](ImageVA address, Instruction& instruction, std::string&) {
        instruction = heavy.instruction; instruction.address = address.value(); return true;
    };
    const auto& checked = controller.checkSelection(identity, addresses, heavyDecoder, nop);
    assert(!checked.error.empty() && !checked.canNop);
    assert(checked.instructions.size() < addresses.size());
    assert(controller.checkedStorageBytes() <= kListingInstructionRetainedStorageCap);

    // The rejected key itself must not be copied, and the prior large cache is
    // released. The adapter is never invoked for an oversized address sequence.
    std::vector<ImageVA> tooMany(kListingInstructionRecordCap + 1);
    size_t calls = 0;
    largestAllocation = 0;
    const auto& refusedSelection = controller.checkSelection(identity, tooMany,
        [&](ImageVA, Instruction&, std::string&) { ++calls; return true; }, nop);
    assert(calls == 0 && !refusedSelection.error.empty() && refusedSelection.instructions.empty());
    assert(!refusedSelection.canNop && largestAllocation < 1024);
    assert(controller.checkedStorageBytes() < 4096);

    // Both snapshot metadata and adapter error text are bounded in the cache.
    const std::array one{ImageVA{0}};
    ++identity.imageRevision;
    const auto& tooLargeContents = controller.checkSelection(identity, one,
        [&](ImageVA, Instruction& instruction, std::string&) {
            instruction = small.instruction;
            instruction.typedOperands.resize(kListingInstructionSnapshotStorageCap / sizeof(TypedOperand) + 1);
            return true;
        }, nop);
    assert(tooLargeContents.instructions.empty() && !tooLargeContents.error.empty() && !tooLargeContents.canNop);
    ++identity.imageRevision;
    const auto& failed = controller.checkSelection(identity, one,
        [&](ImageVA, Instruction&, std::string& reason) { reason.assign(1024u * 1024u, 'e'); return false; }, nop);
    assert(failed.error.size() <= 4096 && !failed.canNop && controller.checkedStorageBytes() < 8192);
    ++identity.imageRevision;
    const auto& contradictory = controller.checkSelection(identity, one,
        [&](ImageVA, Instruction& instruction, std::string& reason) {
            instruction = small.instruction; reason = "partial decode"; return true;
        }, nop);
    assert(contradictory.instructions.empty() && contradictory.error == "partial decode" && !contradictory.canNop);

    // The checked cache has its own raw-byte cap even when metadata is small.
    addresses.clear();
    for (size_t i = 0; i <= kListingInstructionRetainedByteCap / kListingInstructionSnapshotByteCap; ++i)
        addresses.emplace_back(i * kListingInstructionSnapshotByteCap);
    ++identity.imageRevision;
    const auto& rawLimited = controller.checkSelection(identity, addresses,
        [&](ImageVA address, Instruction& instruction, std::string&) {
            instruction.address = address.value();
            instruction.mnemonic = "tableswitch";
            instruction.length = static_cast<uint32_t>(kListingInstructionSnapshotByteCap);
            return true;
        }, nop);
    assert(rawLimited.instructions.size() == kListingInstructionRetainedByteCap / kListingInstructionSnapshotByteCap);
    assert(!rawLimited.error.empty() && !rawLimited.canNop);

    // Address-only compatibility records also charge their nodes and release
    // all retained storage on clear. The advertised row cap remains attainable.
    ListingBoundaryAuthority rows;
    for (size_t i = 0; i != kListingInstructionRecordCap; ++i) assert(rows.acceptDisplayed(i, true));
    assert(!rows.acceptDisplayed(kListingInstructionRecordCap, true));
    assert(rows.retainedStorageBytes() <= kListingInstructionRetainedStorageCap);
    rows.clear();
    assert(rows.retainedBytes() == 0 && rows.retainedStorageBytes() == kListingInstructionMapStorage);
}

int main() {
    ListingInstructionController controller;
    ListingInstructionScope scope{17, 29, {}};
    const auto original = captured(scope, 0, {0x89, 0xc0});
    assert(!controller.retainSelected(original)); // unbound is not a document
    controller.bindScope(scope);
    assert(controller.retainSelected(original));
    assert(controller.retainCursor(original));
    assert(controller.selectedCount() == 1 && controller.selectedRawBytes() == 2);
    ListingInstructionSnapshot validated;
    std::string error;
    // Retained bytes survive destruction of the materialized page and source.
    assert(controller.validateAction(ImageVA{0}, true, ImageVA{0}, nullptr,
        {captured(scope, 0, {0x89, 0xc0}), {}}, validated, error));
    assert(controller.acceptValidated(validated, error));
    assert(controller.analystAccepted(ImageVA{0}));
    assert(!controller.analystAccepted(ImageVA{1}));
    assert(!controller.actionable(ImageVA{1}, false));
    assert(controller.actionable(ImageVA{1}, true));

    // A byte change of the same decoded length cannot inherit displayed authority.
    const auto changed = captured(scope, 0, {0x89, 0xc1});
    assert(!controller.validateAction(ImageVA{0}, true, ImageVA{0}, &changed,
        {changed, {}}, validated, error));
    assert(error.find("changed") != std::string::npos);
    assert(!controller.validateBoundary(ImageVA{0}, {changed, {}}, true, error));
    assert(!controller.analystAccepted(ImageVA{0}));
    assert(controller.validateBoundary(ImageVA{0}, {changed, {}}, true, error));
    controller.replaceAfterPatch({changed, {}}, true, true);
    assert(controller.analystAccepted(ImageVA{0}));
    assert(controller.validateAction(ImageVA{0}, true, ImageVA{0}, nullptr,
        {changed, {}}, validated, error));

    // Current non-code/partial-read failure wins over every retained source.
    assert(!controller.validateAction(ImageVA{0}, true, ImageVA{0}, &changed,
        {{}, "The instruction overlaps classified data."}, validated, error));
    assert(error.find("classified data") != std::string::npos);
    assert(!controller.validateBoundary(ImageVA{0}, {{}, "Partial read"}, true, error));
    controller.invalidateSpan(ImageVA{16}, 1);
    assert(controller.analystAccepted(ImageVA{0}));
    controller.invalidateSpan(ImageVA{1}, 1);
    assert(!controller.analystAccepted(ImageVA{0}));

    // Capture and selection pruning maintain their own counters and action cache.
    const auto high = captured(scope, UINT64_MAX, {0x90});
    assert(controller.retainSelected(high));
    assert(controller.acceptValidated(high, error));
    assert(controller.analystAccepted(ImageVA{UINT64_MAX}));
    controller.invalidateSpan(ImageVA{UINT64_MAX}, UINT64_MAX);
    assert(!controller.analystAccepted(ImageVA{UINT64_MAX}));
    const std::array selection{ImageVA{UINT64_MAX}};
    controller.pruneSelection(selection);
    assert(controller.selectedCount() == 1 && controller.selectedRawBytes() == 1);
    assert(controller.retainedSelectionInRange(ImageVA{UINT64_MAX}, ImageVA{0}).size() == 1);
    controller.deselect(ImageVA{UINT64_MAX});
    assert(controller.selectedCount() == 0 && controller.selectedRawBytes() == 0);

    controller.bindScope(scope);
    assert(controller.retainSelected(original));
    const std::array addresses{ImageVA{0}};
    ListingSelectionIdentity identity{1, 2, 3, 4, false, scope};
    bool classifiedAsData = false;
    int validations = 0;
    auto validate = [&](ImageVA address, Instruction& instruction, std::string& reason) {
        ++validations;
        ListingInstructionSnapshot checked;
        const ListingInstructionObservation observation = classifiedAsData
            ? ListingInstructionObservation{{}, "classified data"}
            : ListingInstructionObservation{original, {}};
        if (!controller.validateAction(address, true, std::nullopt, nullptr, observation, checked, reason)) return false;
        instruction = std::move(checked.instruction);
        return true;
    };
    const auto nop = [](uint32_t bytes) { return bytes == 2; };
    assert(controller.checkSelection(identity, addresses, validate, nop).instructions.size() == 1);
    assert(controller.checkSelection(identity, addresses, validate, nop).canNop);
    assert(validations == 1);
    auto otherOwner = identity;
    otherOwner.scope.decoder.features.armV8 = !scope.decoder.features.armV8;
    const auto& staleCache = controller.checkSelection(otherOwner, addresses, validate, nop);
    assert(staleCache.instructions.empty() && !staleCache.canNop && staleCache.error.find("changed") != std::string::npos);
    assert(validations == 1); // refused before either cache reuse or validation
    assert(controller.checkSelection(identity, addresses, validate, nop).instructions.size() == 1);
    assert(validations == 2);
    classifiedAsData = true;
    ++identity.classificationRevision;
    assert(controller.checkSelection(identity, addresses, validate, nop).instructions.empty());
    assert(validations == 3);
    assert(controller.checkSelection(identity, addresses, validate, nop).error == "classified data");
    scope.decoder.features.armV8 = true; // full decoder changes, not just architecture
    controller.bindScope(scope);
    assert(controller.selectedCount() == 0 && !controller.cursorSnapshot());
    assert(!controller.acceptValidated(original, error));

    // The record/raw-byte cap applies before publication, preserving the accepted set.
    controller.clear();
    controller.bindScope(scope);
    Instruction large;
    large.length = static_cast<uint32_t>(kListingInstructionSnapshotByteCap);
    large.mnemonic = "tableswitch";
    std::vector<uint8_t> source(large.length, 0);
    for (size_t i = 0; i < kListingInstructionRetainedByteCap / large.length; ++i) {
        large.address = i * large.length;
        const auto snapshot = ListingInstructionSnapshot::Capture(scope, large, source.data(), source.size());
        assert(controller.retainSelected(snapshot));
        assert(controller.acceptValidated(snapshot, error));
    }
    const auto retained = controller.selectedCount();
    large.address += large.length;
    const auto overRawLimit = ListingInstructionSnapshot::Capture(scope, large, source.data(), source.size());
    assert(!controller.retainSelected(overRawLimit));
    assert(controller.lastRetentionError() == ListingRetentionError::RawByteLimit);
    assert(!controller.acceptValidated(overRawLimit, error));
    assert(error.find("16 MiB") != std::string::npos);
    assert(controller.selectedCount() == retained);
    assert(controller.selectedRawBytes() == kListingInstructionRetainedByteCap);
    controller.clearSelection();
    assert(controller.selectedRawBytes() == 0);
    storageAndFailureChecks(scope);
    std::puts("listing_instruction_controller_test: all checks passed");
}
