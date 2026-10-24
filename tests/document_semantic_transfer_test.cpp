#include "Core/DocumentContext.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <new>

#undef assert
#define assert(value) do { if (!(value)) { std::fprintf(stderr, "FAILED line %d: %s\n", __LINE__, #value); std::abort(); } } while (false)
thread_local ptrdiff_t allocationFailure = -1;
void* operator new(size_t size) {
    if (allocationFailure == 0) { allocationFailure = -1; throw std::bad_alloc{}; }
    if (allocationFailure > 0) --allocationFailure;
    if (void* result = std::malloc(size ? size : 1)) return result;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }
using namespace ds;
class Decoder final : public IDisassembler {
public:
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "transfer-test"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t, Instruction&) override { return false; }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};
static DocumentContext::DecoderFactory factory = [](const DecoderConfig&) { return std::make_unique<Decoder>(); };
static void load(DocumentContext& document, ProjectState project = {},
    DocumentInstallPersistence persistence = DocumentInstallPersistence::Ephemeral) {
    BinaryFile image; assert(image.loadRaw("transfer.bin", 0));
    project.hash = image.contentHash();
    assert(document.replaceImage(std::move(image), std::move(project), Engine::Zydis, Arch::X64, persistence));
}
struct Comparison {
    SemanticImage left, right;
    std::vector<MetadataTransferProposal> proposals;
    explicit Comparison(uint64_t targetHash) {
        left.contentIdentity = 0x7755; right.contentIdentity = targetHash;
        SemanticFunction from; from.address = 32; from.name = "transferred_name"; from.nameTransferable = true;
        from.prototype = "uint64_t transferred(uint64_t input)";
        for (unsigned i = 0; i < 3; ++i) { SemanticInstruction row; row.address = 32 + i; from.instructions.push_back(row); }
        from.comments.push_back({1, "transferred comment"}); from.bookmarkInstructions.push_back(2);
        SemanticFunction to; to.address = 0;
        for (unsigned i = 0; i < 3; ++i) { SemanticInstruction row; row.address = i; to.instructions.push_back(row); }
        left.functions.push_back(std::move(from)); right.functions.push_back(std::move(to));
        for (auto kind : {MetadataTransferKind::Name, MetadataTransferKind::Comment, MetadataTransferKind::Prototype, MetadataTransferKind::Bookmark}) {
            MetadataTransferProposal proposal; proposal.kind = kind; proposal.sourceFunction = 32; proposal.targetFunction = 0;
            if (kind == MetadataTransferKind::Name) proposal.value = left.functions[0].name;
            if (kind == MetadataTransferKind::Prototype) proposal.value = left.functions[0].prototype;
            if (kind == MetadataTransferKind::Comment || kind == MetadataTransferKind::Bookmark) {
                proposal.sourceInstructionValid = proposal.targetInstructionValid = true;
                proposal.sourceInstructionIndex = proposal.targetInstructionIndex = kind == MetadataTransferKind::Comment ? 1 : 2;
                if (kind == MetadataTransferKind::Comment) proposal.value = left.functions[0].comments[0].text;
            }
            proposals.push_back(std::move(proposal));
        }
    }
    void install(SemanticTransferSource& owner, const DocumentContext& target) && {
        owner.install(std::move(left), std::move(right), std::move(proposals), {}, target.captureSemanticTransferImage());
    }
};
static DocumentSemanticTransferSelection all(const SemanticTransferSource& owner) {
    return {owner.ticket(MetadataTransferDirection::LeftToRight), {0, 1, 2, 3}};
}
int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    { std::ofstream file("transfer.bin", std::ios::binary); const std::string bytes(512, '\x90'); file.write(bytes.data(), bytes.size()); }
    {
        // The issuer owns values, not const views over mutable caller aliases.
        // A fresh selection ticket cannot bless an older comparison image.
        DocumentContext owner(DocumentId{16100}, "image witness", factory); load(owner);
        auto comparison = Comparison(owner.project().hash);
        auto image = owner.captureSemanticTransferImage();
        SemanticTransferSource immutable;
        immutable.install(comparison.left, comparison.right, comparison.proposals, {}, image);
        comparison.left.functions[0].name = "mutated alias";
        comparison.left.functions[0].comments.clear(); comparison.proposals.clear();
        auto selected = all(immutable);
        assert(owner.transferSemanticMetadata(owner.editTicket(), selected, "owned evidence").edit.applied());
        assert(owner.project().names.at(0) == "transferred_name" && owner.project().comments.at(1) == "transferred comment");
        auto pending = owner.prepareSemanticTransfer(owner.editTicket(), selected, "stale image");
        assert(pending.ready());
        const uint8_t changed = 0xC3; assert(owner.writeImage(0, &changed, 1) == 1);
        assert(image.image()->bytes()[0] == 0x90 && owner.binary().bytes()[0] == changed);
        allocationFailure = 0; auto refused = owner.commitSemanticTransfer(std::move(pending));
        assert(allocationFailure == 0); allocationFailure = -1;
        assert(!refused.edit.accepted());
        assert(!owner.transferSemanticMetadata(owner.editTicket(), selected, "fresh ticket old evidence").edit.accepted());
        Comparison(owner.project().hash).install(immutable, owner); selected = all(immutable);
        assert(immutable.ticket(MetadataTransferDirection::LeftToRight).matchesTarget(owner.editTicket(), owner.decoderConfig()));
        assert(!immutable.ticket(MetadataTransferDirection::RightToLeft).matchesTarget(owner.editTicket(), owner.decoderConfig()));
        auto config = owner.decoderConfig(); config.byteOrder = ByteOrder::Big;
        assert(owner.setDecoderConfiguration(config));
        assert(!owner.transferSemanticMetadata(owner.editTicket(), selected, "decoder changed").edit.accepted());
        BinaryFile remapped; assert(remapped.loadRaw("transfer.bin", 0x1000));
        assert(owner.replaceImage(std::move(remapped), {}, Engine::Zydis, Arch::X64, DocumentInstallPersistence::Ephemeral));
        assert(!owner.transferSemanticMetadata(owner.editTicket(), selected, "mapping changed").edit.accepted());
        SemanticTransferSource diskOnly;
        comparison = Comparison(owner.project().hash);
        diskOnly.install(std::move(comparison.left), std::move(comparison.right), std::move(comparison.proposals));
        assert(!owner.transferSemanticMetadata(owner.editTicket(), all(diskOnly), "unwitnessed disk").edit.accepted());
    }
    {
        DocumentContext owner(DocumentId{16104}, "current target metadata", factory); load(owner);
        SemanticTransferSource comparison; Comparison(owner.project().hash).install(comparison, owner);
        // These edits occur after comparison but before first selection. The
        // proposal values remain captured source evidence; current target
        // conflicts are recalculated under the newly selected edit ticket.
        assert(owner.editAnnotations(owner.editTicket(), SetDocumentName{ImageVA{0}, "latest target name"}, "new name").applied());
        assert(owner.editAnnotations(owner.editTicket(), SetDocumentComment{ImageVA{1}, "transferred comment"}, "matching comment").applied());
        assert(owner.editOverrides(owner.editTicket(), UndefineDocumentFunction{ImageVA{0}}, "new undefined decision").applied());
        const auto current = SerializeProject(owner.project());
        const auto outcome = owner.transferSemanticMetadata(owner.editTicket(), all(comparison), "selected now");
        assert(outcome.edit.applied() && outcome.rows.size() == 4);
        assert(outcome.rows[0].result.status == SemanticTransferStatus::Applied);
        assert(outcome.rows[1].result.status == SemanticTransferStatus::Unchanged);
        assert(outcome.rows[2].result.status == SemanticTransferStatus::TargetExplicitlyUndefined);
        assert(outcome.rows[3].result.status == SemanticTransferStatus::Applied);
        assert(owner.project().functionOverrides[0].action == PjFunctionAction::Undefine);
        assert(owner.replayProjectEdit(owner.editTicket(), false).applied());
        assert(SerializeProject(owner.project()) == current);
    }
    DocumentContext document(DocumentId{16101}, "transfer", factory);
    ProjectState initial;
    initial.names[64] = std::string(96, 'N'); initial.comments[64] = std::string(96, 'C');
    initial.bookmarks.push_back({64, std::string(96, 'B')});
    initial.functionOverrides.push_back({0, PjFunctionAction::Define, true, 8, PjOverrideBool::True});
    load(document, initial);
    SemanticTransferSource source; Comparison(document.project().hash).install(source, document);
    auto selection = all(source);
    const auto before = SerializeProject(document.project());
    const auto ticket = document.editTicket(); const auto epoch = document.analysis().epoch();
    const auto namesGeneration = document.annotationGeneration(), overridesGeneration = document.overrideGeneration();
    const auto* untouchedName = document.project().names.at(64).data();
    const auto* untouchedComment = document.project().comments.at(64).data();
    const auto* untouchedBookmark = document.project().bookmarks[0].label.data();
    auto prepared = document.prepareSemanticTransfer(ticket, selection, "selected metadata");
    assert(prepared.ready() && prepared.preview().rows.size() == 4 && SerializeProject(document.project()) == before);
    allocationFailure = 0; auto result = document.commitSemanticTransfer(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(result.edit.applied() && result.edit.domains == (DocumentNames | DocumentComments | DocumentBookmarks | DocumentOverrides));
    assert(document.revision() == ticket.revision + 1 && document.binary().imageRevision() == ticket.imageRevision);
    assert(document.analysis().epoch() == epoch + 1 && document.annotationGeneration() == namesGeneration + 1 && document.overrideGeneration() == overridesGeneration + 1);
    assert(document.projectUndoCount() == 1 && document.nextProjectEdit(false)->semanticTransferTransaction);
    assert(document.project().names.at(64).data() == untouchedName && document.project().comments.at(64).data() == untouchedComment);
    assert(document.project().bookmarks[0].label.data() == untouchedBookmark);
    assert(document.project().functionOverrides[0].exactSize == 8 && document.project().functionOverrides[0].noreturn == PjOverrideBool::True);
    const auto applied = SerializeProject(document.project());
    source.retire(); // Accepted history owns its own values, not the source lease.
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && SerializeProject(document.project()) == before);
    assert(document.replayProjectEdit(document.editTicket(), true).applied() && SerializeProject(document.project()) == applied);
    assert(document.project().names.at(64).data() == untouchedName && document.project().bookmarks[0].label.data() == untouchedBookmark);
    Comparison(document.project().hash).install(source, document); selection = all(source);
    const auto same = document.editTicket();
    assert(document.transferSemanticMetadata(same, selection, "same").edit.status == DocumentEditStatus::Unchanged);
    assert(document.revision() == same.revision);
    assert(document.editAnnotations(document.editTicket(), SetDocumentComment{ImageVA{80}, "temporary"}, "temporary").applied());
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    assert(document.transferSemanticMetadata(document.editTicket(), selection, "same retains redo").edit.status == DocumentEditStatus::Unchanged);
    assert(document.projectRedoCount() == 1);

    // Retired source, replacement comparison, stale target and wrong side each
    // reject the whole command, even when some selected rows would be valid.
    auto retired = document.prepareSemanticTransfer(document.editTicket(), selection, "source retired");
    source.retire(); assert(!document.commitSemanticTransfer(std::move(retired)).edit.accepted());
    assert(!document.transferSemanticMetadata(document.editTicket(), selection, "old token").edit.accepted());
    Comparison(document.project().hash).install(source, document); selection = all(source);
    auto superseded = document.prepareSemanticTransfer(document.editTicket(), selection, "superseded");
    Comparison(document.project().hash).install(source, document);
    assert(!document.commitSemanticTransfer(std::move(superseded)).edit.accepted());
    selection = all(source);
    auto stale = document.prepareSemanticTransfer(document.editTicket(), selection, "stale revision");
    assert(document.editAnnotations(document.editTicket(), SetDocumentComment{ImageVA{80}, "newer"}, "newer").applied());
    assert(!document.commitSemanticTransfer(std::move(stale)).edit.accepted());
    DocumentContext other(DocumentId{16102}, "other", factory); load(other);
    auto cross = document.prepareSemanticTransfer(document.editTicket(), selection, "wrong document");
    assert(!other.commitSemanticTransfer(std::move(cross)).edit.accepted());
    auto staleBytes = document.prepareSemanticTransfer(document.editTicket(), selection, "stale bytes");
    const uint8_t byte = 0xC3; assert(document.writeImage(100, &byte, 1) == 1);
    assert(!document.commitSemanticTransfer(std::move(staleBytes)).edit.accepted());
    auto replaced = document.prepareSemanticTransfer(document.editTicket(), selection, "replaced target");
    load(document, initial); assert(!document.commitSemanticTransfer(std::move(replaced)).edit.accepted());
    auto mixed = Comparison(document.project().hash);
    mixed.proposals[3].direction = MetadataTransferDirection::RightToLeft;
    std::move(mixed).install(source, document); selection = all(source);
    assert(!document.transferSemanticMetadata(document.editTicket(), selection, "mixed target sides").edit.accepted());
    assert(SerializeProject(document.project()) == before);

    // Keep valid-current accepted-subset behavior; invalid/undefined proposals
    // retain row diagnostics, and the remaining rows still form one transaction.
    ProjectState suppressed = initial; suppressed.functionOverrides[0] = {0, PjFunctionAction::Undefine};
    load(document, suppressed);
    auto partial = Comparison(document.project().hash); partial.proposals[1].sourceInstructionValid = false;
    std::move(partial).install(source, document); selection = all(source);
    result = document.transferSemanticMetadata(document.editTicket(), selection, "accepted subset");
    assert(result.edit.applied() && result.rows[1].result.status == SemanticTransferStatus::InvalidProposal);
    assert(result.rows[2].result.status == SemanticTransferStatus::TargetExplicitlyUndefined);
    assert(document.project().comments.size() == 1 && document.project().names.size() == 2 && document.project().bookmarks.size() == 2);
    assert(document.projectUndoCount() == 1 && document.replayProjectEdit(document.editTicket(), false).applied());

    // Conflicting selected proposals keep comparison order, not click order.
    load(document, initial); auto conflict = Comparison(document.project().hash);
    auto second = conflict.left.functions[0]; second.address = 48; second.name = "later name";
    conflict.left.functions.push_back(second);
    auto later = conflict.proposals[0]; later.sourceFunction = 48; later.value = second.name;
    conflict.proposals.push_back(later); std::move(conflict).install(source, document);
    DocumentSemanticTransferSelection reversed{source.ticket(MetadataTransferDirection::LeftToRight), {4, 0}};
    result = document.transferSemanticMetadata(document.editTicket(), reversed, "ordered conflicts");
    assert(result.edit.applied() && document.project().names.at(0) == "later name" && document.projectUndoCount() == 1);
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && SerializeProject(document.project()) == before);

    // Preparation faults never publish an accepted prefix or retire workers.
    load(document, initial); Comparison(document.project().hash).install(source, document); selection = all(source);
    const auto faultTicket = document.editTicket(); const auto faultEpoch = document.analysis().epoch();
    size_t faults = 0;
    for (ptrdiff_t point = 0; point < 512; ++point) {
        std::string label = "faulted combined transfer"; allocationFailure = point;
        auto attempt = document.prepareSemanticTransfer(faultTicket, selection, std::move(label));
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        assert(SerializeProject(document.project()) == before && document.revision() == faultTicket.revision);
        assert(document.analysis().epoch() == faultEpoch && document.projectUndoCount() == 0);
        if (attempt.ready()) { assert(!consumed); break; }
        assert(consumed && !attempt.preview().edit.error.empty()); ++faults;
    }
    assert(faults > 20 && faults < 512);
    std::printf("Semantic transfer: %zu preparation allocation faults passed\n", faults);
    prepared = document.prepareSemanticTransfer(faultTicket, selection, "allocation-free commit");
    assert(prepared.ready()); allocationFailure = 0; result = document.commitSemanticTransfer(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1; assert(result.edit.applied());
    const auto replayTicket = document.editTicket(); size_t replayFaults = 0;
    for (ptrdiff_t point = 0; point < 512; ++point) {
        allocationFailure = point; auto replay = document.replayProjectEdit(replayTicket, false);
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        if (replay.applied()) { assert(!consumed); break; }
        assert(consumed && !replay.error.empty()); ++replayFaults;
        assert(SerializeProject(document.project()) == applied && document.revision() == replayTicket.revision);
        assert(document.projectUndoCount() == 1 && document.projectRedoCount() == 0);
    }
    assert(replayFaults > 5 && replayFaults < 512 && SerializeProject(document.project()) == before);
    std::printf("Semantic transfer: %zu history allocation faults passed\n", replayFaults);

    // A hostile repeated source-metadata scan is refused before row planning.
    auto expensive = Comparison(document.project().hash);
    expensive.left.functions[0].comments.assign(100'000, {1, "transferred comment"});
    const auto comment = expensive.proposals[1]; expensive.proposals.assign(20, comment);
    std::move(expensive).install(source, document);
    DocumentSemanticTransferSelection overload{source.ticket(MetadataTransferDirection::LeftToRight), {}};
    for (size_t i = 0; i < 20; ++i) overload.indices.push_back(i);
    const auto workTicket = document.editTicket();
    const auto overloadResult = document.transferSemanticMetadata(workTicket, overload, "work limit");
    assert(!overloadResult.edit.accepted() && overloadResult.edit.error.find("work limit") != std::string::npos);
    assert(document.revision() == workTicket.revision && SerializeProject(document.project()) == before && document.projectRedoCount() == 1);

    Comparison(document.project().hash).install(source, document); selection = all(source);
    auto barrier = document.prepareSemanticTransfer(document.editTicket(), selection, std::string(kDocumentHistoryBytes, 'L'));
    assert(barrier.ready() && barrier.preview().edit.historyBarrier);
    allocationFailure = 0; result = document.commitSemanticTransfer(std::move(barrier));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(result.edit.applied() && document.projectUndoCount() == 0 && document.projectRedoCount() == 0);

    DocumentContext durable(DocumentId{16103}, "durable transfer", factory);
    load(durable, initial, DocumentInstallPersistence::RequiresInitialSave);
    bool failSave = true; std::string saved;
    durable.setSaveCallback([&](const BinaryFile&, const ProjectState& project, std::string& error) {
        if (failSave) { error = "fixture disk failure"; return false; }
        saved = SerializeProject(project); return true;
    });
    Comparison(durable.project().hash).install(source, durable); selection = all(source);
    assert(durable.transferSemanticMetadata(durable.editTicket(), selection, "durable selection").edit.applied());
    assert(!durable.flush() && durable.dirty());
    BinaryFile replacement; assert(replacement.loadRaw("transfer.bin", 0));
    assert(!durable.replaceImage(std::move(replacement), {}, Engine::Zydis, Arch::X64, DocumentInstallPersistence::Ephemeral));
    failSave = false; assert(durable.flush() && !durable.dirty());
    ProjectState roundtrip; assert(DeserializeProject(saved, roundtrip));
    assert(roundtrip.names.at(0) == "transferred_name" && roundtrip.comments.at(1) == "transferred comment");
    assert(roundtrip.functionOverrides[0].prototype == "uint64_t transferred(uint64_t input)" && roundtrip.bookmarks.size() == 2);
    std::puts("document_semantic_transfer_test: passed");
}
