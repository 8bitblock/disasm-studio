#include "Core/DocumentContext.h"
#include "Core/PatchedImage.h"
#include "Core/DebuggerMemoryCommandPolicy.h"
#include <cassert>
#include <cstdlib>
#include <cstdio>
#include <new>
#include <cstring>
#include <fstream>
#include <type_traits>
#undef assert
#define assert(value) do { if (!(value)) { std::fprintf(stderr, "FAILED line %d: %s\n", __LINE__, #value); std::abort(); } } while (false)

// Fail one owner-thread allocation at each preparation boundary. Worker
// allocations are deliberately independent of this deterministic seam.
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
    const char* engineName() const override { return "patch-test"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t, Instruction&) override { return false; }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};
static DocumentContext::DecoderFactory factory = [](const DecoderConfig&) { return std::make_unique<Decoder>(); };
static void load(DocumentContext& document, size_t size = 256) {
    BinaryFile image;
    assert(image.loadFromMemory(std::vector<uint8_t>(size, 0x90), 0, "patch-test"));
    ProjectState project; project.hash = image.contentHash();
    assert(document.replaceImage(std::move(image), std::move(project), Engine::Zydis, Arch::X64,
        DocumentInstallPersistence::Ephemeral));
}
static_assert(!std::is_constructible_v<ImageVA, RuntimeVA>);
static_assert(!std::is_constructible_v<ImageVA, FileOffset>);
static void checkClaimedPatchPublication() {
    using namespace ds::debugger_detail;
    std::puts("Document patch: allocation-free native decision publication/refusal");
    DocumentContext document(DocumentId{12120}, "claimed-publication", factory);
    DocumentContext other(DocumentId{12121}, "wrong-owner", factory);
    load(document); load(other);
    const DebugPauseIdentity pause{{17, 19}, 23, 29, 31, 0};
    const DebugPauseState current{pause, true, false, false, true, false};
    auto run = [&](PreparedDocumentPatch&& prepared, DocumentContext& destination,
                   DocumentPatchCommitAttempt expected) {
        ProvisionalMemoryDecision decision(37, pause);
        assert(decision.beginApply() && decision.prepared(100));
        assert(decision.claimPublication(37, current, 99) == DebugCommandError::None);
        DocumentEditResult output;
        output.status = DocumentEditStatus::Applied; // reused output cannot retain an earlier success on refusal
        allocationFailure = 0;
        const auto committed = destination.tryCommitPatchEdit(std::move(prepared), output,
            DocumentLiveImageCommit::PreserveVerifiedIdentity);
        assert(allocationFailure == 0); allocationFailure = -1;
        assert(committed == expected);
        const bool accepted = committed == DocumentPatchCommitAttempt::Applied ||
                              committed == DocumentPatchCommitAttempt::Unchanged;
        assert(output.accepted() == accepted);
        assert(decision.publicationFinished(accepted));
        if (accepted) {
            assert(decision.ownerAction() == MemoryOwnerAction::Commit && decision.publicationApplied());
            assert(!prepared.ready());
            DocumentEditResult duplicate;
            allocationFailure = 0;
            assert(destination.tryCommitPatchEdit(std::move(prepared), duplicate) == DocumentPatchCommitAttempt::NotPrepared);
            assert(allocationFailure == 0); allocationFailure = -1;
        } else {
            assert(decision.ownerAction() == MemoryOwnerAction::Rollback && !decision.publicationApplied());
            assert(output.error.empty()); // refusal diagnostic is formatted outside the claim
        }
    };
    auto prepare = [&] { return document.preparePatchEdit(document.editTicket(),
        UpsertDocumentPatch{ImageVA{0}, 0, {0x11, 0x12}}, "claimed-patch"); };
    const auto ticket = document.editTicket();
    const auto epoch = document.analysis().epoch();
    run(prepare(), document, DocumentPatchCommitAttempt::Applied);
    assert(document.binary().bytes()[0] == 0x11 && document.binary().bytes()[1] == 0x12);
    assert(document.revision() == ticket.revision + 1 && document.projectUndoCount() == 1);
    assert(document.analysis().epoch() > epoch && document.dirty());
    run(prepare(), document, DocumentPatchCommitAttempt::Unchanged);
    assert(document.revision() == ticket.revision + 1 && document.projectUndoCount() == 1);
    auto stale = prepare();
    assert(document.editAnnotations(document.editTicket(), SetDocumentComment{ImageVA{0}, "new revision"}, "comment").applied());
    const auto newer = document.editTicket();
    run(std::move(stale), document, DocumentPatchCommitAttempt::Stale);
    assert(document.revision() == newer.revision && document.projectUndoCount() == 2);
    run(prepare(), other, DocumentPatchCommitAttempt::Stale);
    assert(other.projectUndoCount() == 0 && other.binary().bytes()[0] == 0x90);
    auto replaced = prepare();
    load(document);
    run(std::move(replaced), document, DocumentPatchCommitAttempt::Stale);
    assert(document.projectUndoCount() == 0 && document.binary().bytes()[0] == 0x90);
    run(PreparedDocumentPatch{}, document, DocumentPatchCommitAttempt::NotPrepared);
}
static void installRecovery(DocumentContext& document, bool malformed = true,
    DocumentInstallPersistence persistence = DocumentInstallPersistence::Ephemeral) {
    BinaryFile image;
    assert(image.loadFromMemory(std::vector<uint8_t>(256, 0x90), 0, "saved-patch-test"));
    ProjectState project; project.hash = image.contentHash();
    project.patchSets = {{7, "disabled", false}};
    project.patches = {{0, {0x90, 0x90}, {0x11, 0x12}}, {1, {0x90}, {0x21}}};
    if (malformed) project.patches.push_back({5, {0x99}, {0x31}, 7});
    // Runtime flags carried by an incoming project never grant authority.
    project.patchRecoveryPending = false;
    project.patchRecoveryImageRevision = UINT64_MAX;
    assert(document.replaceImage(std::move(image), std::move(project), Engine::Zydis, Arch::X64, persistence));
    assert(document.project().patchRecoveryPending);
    assert(document.project().patchRecoveryImageRevision == document.binary().imageRevision());
}
static void checkSavedRecovery() {
    std::puts("Document patch: saved recovery ownership/commit");
    DocumentContext recovery(DocumentId{12101}, "recovery", factory);
    installRecovery(recovery);
    const auto original = recovery.binary().bytes();
    const auto initial = recovery.editTicket();
    const auto initialEpoch = recovery.analysis().epoch();
    assert(!recovery.editPatches(initial, RemoveDocumentPatch{2}, "ordinary removal").accepted());
    auto failed = recovery.recoverSavedPatches(initial);
    assert(failed.status == DocumentPatchRecoveryStatus::Pending && failed.selection);
    assert(failed.selection->failedPatch == 2 && failed.error.find("patch #3") != std::string::npos);
    assert(!failed.recordsChanged && !failed.imageChanged && !failed.historyBarrier);
    assert(failed.selection->image.capacity() == 0);
    assert(recovery.project().patches.size() == 3 && recovery.project().patches[1].address == 1);
    assert(recovery.binary().bytes() == original && recovery.revision() == initial.revision);
    assert(recovery.binary().imageRevision() == initial.imageRevision && recovery.analysis().epoch() == initialEpoch);
    assert(recovery.editAnnotations(recovery.editTicket(), SetDocumentComment{ImageVA{0}, "retained"}, "comment").applied());
    const auto annotated = recovery.editTicket();
    failed = recovery.recoverSavedPatches(annotated);
    assert(failed.status == DocumentPatchRecoveryStatus::Pending && recovery.projectUndoCount() == 1);
    assert(recovery.revision() == annotated.revision && recovery.binary().bytes() == original);
    assert(!recovery.recoverSavedPatches(annotated, ForgetSavedDocumentPatch{3}).accepted());
    auto stale = recovery.prepareSavedPatchRecovery(annotated, ForgetSavedDocumentPatch{2});
    assert(stale.ready() && stale.preview().historyBarrier);
    assert(recovery.editAnnotations(annotated, SetDocumentName{ImageVA{0}, "name"}, "name").applied());
    assert(!recovery.commitSavedPatchRecovery(std::move(stale)).accepted());
    assert(recovery.project().patches.size() == 3 && recovery.projectUndoCount() == 2);
    auto prepared = recovery.prepareSavedPatchRecovery(recovery.editTicket(), ForgetSavedDocumentPatch{2});
    assert(prepared.ready() && prepared.preview().recovered() && prepared.preview().recordsChanged);
    const auto beforeCommit = recovery.editTicket();
    allocationFailure = 0;
    auto restored = recovery.commitSavedPatchRecovery(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(restored.recovered() && restored.historyBarrier && restored.imageChanged);
    assert(!recovery.project().patchRecoveryPending && recovery.project().patchRecoveryImageRevision == 0);
    assert(recovery.project().patches.size() == 2 && recovery.project().patches[1].address == 1);
    assert(recovery.binary().bytes()[0] == 0x11 && recovery.binary().bytes()[1] == 0x21);
    assert(recovery.projectUndoCount() == 0 && recovery.projectRedoCount() == 0);
    assert(recovery.revision() == beforeCommit.revision + 1);
    assert(recovery.project().comments.at(0) == "retained" && recovery.project().names.at(0) == "name");
    // A repeated successful retry is a no-op and preserves unrelated redo.
    assert(recovery.editAnnotations(recovery.editTicket(), SetDocumentComment{ImageVA{0}, "new"}, "comment").applied());
    assert(recovery.replayProjectEdit(recovery.editTicket(), false).applied());
    const auto recoveredTicket = recovery.editTicket();
    const auto recoveredEpoch = recovery.analysis().epoch();
    auto unchanged = recovery.recoverSavedPatches(recoveredTicket);
    assert(unchanged.recovered() && !unchanged.recordsChanged && !unchanged.imageChanged && !unchanged.historyBarrier);
    assert(recovery.projectRedoCount() == 1 && recovery.revision() == recoveredTicket.revision);
    assert(recovery.analysis().epoch() == recoveredEpoch);
    assert(!recovery.recoverSavedPatches(recoveredTicket, ForgetSavedDocumentPatch{0}).accepted());

    // Forget exactly one row even when the remainder still cannot recover.
    DocumentContext stillPending(DocumentId{12102}, "pending", factory);
    installRecovery(stillPending);
    auto forgotten = stillPending.recoverSavedPatches(stillPending.editTicket(), ForgetSavedDocumentPatch{0});
    assert(forgotten.status == DocumentPatchRecoveryStatus::Pending && forgotten.recordsChanged && forgotten.historyBarrier);
    assert(stillPending.project().patches.size() == 2 && stillPending.project().patches[0].address == 1);
    assert(stillPending.project().patches[1].address == 5 && stillPending.binary().bytes() == original);
    assert(forgotten.error.find("patch #2") != std::string::npos && stillPending.project().patchRecoveryPending);
    const uint8_t unrelated = 0x33;
    assert(stillPending.writeImage(12, &unrelated, 1) == 1);
    assert(!stillPending.recoverSavedPatches(stillPending.editTicket()).accepted());
    assert(!stillPending.recoverSavedPatches(stillPending.editTicket(), ForgetSavedDocumentPatch{1}).accepted());
    assert(stillPending.project().patches.size() == 2 && stillPending.project().patchRecoveryPending);

    DocumentContext replaced(DocumentId{12103}, "replacement", factory);
    installRecovery(replaced, false);
    auto oldImage = replaced.prepareSavedPatchRecovery(replaced.editTicket(), RetrySavedDocumentPatches{});
    assert(oldImage.ready());
    installRecovery(replaced, false);
    assert(!replaced.commitSavedPatchRecovery(std::move(oldImage)).accepted());
    auto wrongOwner = replaced.prepareSavedPatchRecovery(replaced.editTicket(), RetrySavedDocumentPatches{});
    assert(!recovery.commitSavedPatchRecovery(std::move(wrongOwner)).accepted());
    const auto cleanTicket = replaced.editTicket();
    auto clean = replaced.recoverSavedPatches(cleanTicket);
    assert(clean.recovered() && clean.imageChanged && !clean.recordsChanged && !clean.historyBarrier);
    assert(replaced.revision() == cleanTicket.revision && replaced.projectUndoCount() == 0);

    // Disabled-only recovery is metadata-only, retaining worker/byte identity.
    DocumentContext disabled(DocumentId{12104}, "disabled", factory);
    BinaryFile disabledImage; assert(disabledImage.loadFromMemory(original, 0, "disabled"));
    ProjectState disabledProject; disabledProject.patchSets = {{7, "disabled", false}};
    disabledProject.patches = {{0, {0x90}, {0x11}, 7}};
    assert(disabled.replaceImage(std::move(disabledImage), std::move(disabledProject), Engine::Zydis, Arch::X64,
        DocumentInstallPersistence::Ephemeral));
    const auto disabledTicket = disabled.editTicket();
    const auto disabledEpoch = disabled.analysis().epoch();
    auto disabledResult = disabled.recoverSavedPatches(disabledTicket);
    assert(disabledResult.recovered() && !disabledResult.imageChanged && disabledResult.selection->image.capacity() == 0);
    assert(disabled.binary().imageRevision() == disabledTicket.imageRevision && disabled.analysis().epoch() == disabledEpoch);

    size_t allocationFailures = 0;
    for (bool forget : {false, true}) {
        DocumentContext fault(DocumentId{12105}, "recovery-fault", factory);
        installRecovery(fault, forget);
        assert(fault.editAnnotations(fault.editTicket(), SetDocumentName{ImageVA{0}, "retained"}, "name").applied());
        const auto ticket = fault.editTicket();
        const auto epoch = fault.analysis().epoch();
        const auto patchCount = fault.project().patches.size();
        const DocumentPatchRecoveryCommand command = forget
            ? DocumentPatchRecoveryCommand{ForgetSavedDocumentPatch{2}}
            : DocumentPatchRecoveryCommand{RetrySavedDocumentPatches{}};
        bool committed = false;
        for (ptrdiff_t allocation = 0; allocation < 200; ++allocation) {
            allocationFailure = allocation;
            auto attempt = fault.prepareSavedPatchRecovery(ticket, command);
            allocationFailure = -1;
            assert(fault.revision() == ticket.revision && fault.binary().imageRevision() == ticket.imageRevision);
            assert(fault.analysis().epoch() == epoch && fault.binary().bytes() == original);
            assert(fault.project().patches.size() == patchCount && fault.projectUndoCount() == 1);
            assert(fault.project().patchRecoveryPending);
            if (!attempt.ready()) { ++allocationFailures; continue; }
            assert(attempt.preview().recovered());
            allocationFailure = 0;
            auto result = fault.commitSavedPatchRecovery(std::move(attempt));
            assert(allocationFailure == 0); allocationFailure = -1;
            assert(result.recovered()); committed = true;
            assert(fault.projectUndoCount() == (forget ? 0 : 1));
            assert(fault.revision() == ticket.revision + (forget ? 1 : 0));
            break;
        }
        assert(committed);
    }
    assert(allocationFailures > 10);

    // Forget is durable intent: a failed final save must still block replacing
    // its owner, even after the remaining saved patches recovered successfully.
    bool allowSave = false; size_t saves = 0;
    DocumentContext durable(DocumentId{12106}, "durable", factory, Engine::Zydis, Arch::X64,
        [&](const BinaryFile& image, const ProjectState& project, std::string& error) {
            ++saves;
            assert(project.patches.size() == 2 && project.patches[0].address == 0 && project.patches[1].address == 1);
            assert(image.bytes()[0] == 0x11 && image.bytes()[1] == 0x21);
            if (!allowSave) error = "injected persistence failure";
            return allowSave;
        });
    installRecovery(durable, true, DocumentInstallPersistence::DurableSnapshot);
    assert(!durable.dirty());
    assert(durable.recoverSavedPatches(durable.editTicket()).status == DocumentPatchRecoveryStatus::Pending);
    assert(!durable.dirty() && saves == 0);
    assert(durable.recoverSavedPatches(durable.editTicket(), ForgetSavedDocumentPatch{2}).recovered());
    assert(durable.dirty());
    std::string error; assert(!durable.flush(&error) && error == "injected persistence failure");
    const auto dirtyTicket = durable.editTicket();
    BinaryFile next; assert(next.loadFromMemory(original, 0, "next"));
    assert(!durable.replaceImage(std::move(next), {}, Engine::Zydis, Arch::X64,
        DocumentInstallPersistence::DurableSnapshot));
    assert(durable.editTicket().imageGeneration == dirtyTicket.imageGeneration && durable.dirty());
    allowSave = true; assert(durable.flush(&error) && !durable.dirty());
    std::printf("Saved patch recovery passed (%zu allocation failure boundaries).\n", allocationFailures);
}
static void checkAliases() {
    std::vector<uint8_t> bytes(0x600, 0);
    auto put16 = [&](size_t at, uint16_t value) { std::memcpy(bytes.data() + at, &value, 2); };
    auto put32 = [&](size_t at, uint32_t value) { std::memcpy(bytes.data() + at, &value, 4); };
    bytes[0] = 'M'; bytes[1] = 'Z'; put32(0x3c, 0x80); put32(0x80, 0x4550);
    put16(0x84, 0x14c); put16(0x86, 2); put16(0x94, 0xe0); put16(0x96, 0x102);
    constexpr size_t opt = 0x98, first = opt + 0xe0, second = first + 40;
    put16(opt, 0x10b); put32(opt + 16, 0x1000); put32(opt + 28, 0x400000);
    put32(opt + 32, 0x1000); put32(opt + 36, 0x200); put32(opt + 56, 0x3000);
    put32(opt + 60, 0x400); put32(opt + 92, 16);
    for (size_t section : {first, second}) {
        put32(section + 8, 0x200); put32(section + 16, 0x200); put32(section + 20, 0x400);
        put32(section + 36, 0x60000020);
    }
    put32(first + 12, 0x1000); put32(second + 12, 0x2000); bytes[0x410] = 0x31;
    const char* path = "document_patch_alias.exe";
    { std::ofstream file(path, std::ios::binary); file.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
    DocumentContext alias(DocumentId{12004}, "aliases", factory);
    assert(alias.loadFile(path, Engine::Zydis, Arch::X86));
    assert(alias.editPatches(alias.editTicket(), UpsertDocumentPatch{ImageVA{0x401010}, 0, {0xA1}}, "first").applied());
    assert(alias.editPatches(alias.editTicket(), UpsertDocumentPatch{ImageVA{0x402010}, 0, {0xB1}}, "alias").applied());
    assert(alias.project().patches[1].orig == std::vector<uint8_t>{0x31});
    assert(alias.binary().bytes()[0x410] == 0xB1);
    assert(alias.editPatches(alias.editTicket(), RemoveDocumentPatch{1}, "remove alias").applied());
    assert(alias.binary().bytes()[0x410] == 0xA1);
    std::remove(path);
}
int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    checkClaimedPatchPublication();
    std::puts("Document patch: initial ownership/order checks");
    DocumentContext document(DocumentId{12001}, "patch", factory);
    load(document);
    auto apply = [&](const DocumentPatchCommand& command) {
        return document.editPatches(document.editTicket(), command, "patch");
    };
    const auto snapshot = document.binary().snapshot();
    const auto initial = document.editTicket();
    assert(apply(UpsertDocumentPatch{ImageVA{0}, 0, {0x11, 0x12}}).applied());
    assert(document.revision() == initial.revision + 1);
    assert(document.binary().imageRevision() == initial.imageRevision + 1);
    assert(document.projectUndoCount() == 1 && snapshot->bytes()[0] == 0x90);
    assert(document.project().patches[0].orig == std::vector<uint8_t>({0x90, 0x90}));
    assert(apply(UpsertDocumentPatch{ImageVA{1}, 0, {0x21, 0x22}}).applied());
    assert(document.binary().bytes()[1] == 0x21);
    assert(document.project().patches[1].orig == std::vector<uint8_t>({0x90, 0x90}));
    assert(apply(RemoveDocumentPatch{0}).applied());
    assert(document.binary().bytes()[0] == 0x90 && document.binary().bytes()[1] == 0x21);
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    assert(document.project().patches.size() == 2 && document.project().patches[0].address == 0);
    const auto unchanged = document.editTicket();
    const auto redo = document.projectRedoCount();
    assert(apply(UpsertDocumentPatch{ImageVA{0}, 0, {0x11, 0x12}}).status == DocumentEditStatus::Unchanged);
    assert(!apply(UpsertDocumentPatch{ImageVA{0}, 0, {0x33}}).accepted());
    assert(!apply(UpsertDocumentPatch{ImageVA{255}, 0, {0, 0}}).accepted());
    assert(document.revision() == unchanged.revision && document.projectRedoCount() == redo);
    assert(!document.editPatches(initial, RemoveDocumentPatch{0}, "stale").accepted());

    // Malformed saved intent enters only through image installation. Recovery
    // must name the original visible row and leave all bytes/records intact.
    DocumentContext malformed(DocumentId{12005}, "malformed", factory);
    load(malformed);
    ProjectState malformedProject = malformed.project();
    malformedProject.patches={{0,{0x90},{0x11}},{UINT64_MAX,{0x90},{0x22}}};
    BinaryFile malformedImage = *malformed.binary().snapshot();
    assert(malformed.replaceImage(std::move(malformedImage), std::move(malformedProject), malformed.decoderConfig(), DocumentInstallPersistence::Ephemeral));
    const auto malformedTicket = malformed.editTicket();
    const auto malformedBytes = malformed.binary().bytes();
    const auto malformedHistory = malformed.projectUndoCount();
    const auto refusedRecovery = malformed.recoverSavedPatches(malformedTicket);
    assert(!refusedRecovery.recovered());
    assert(refusedRecovery.error.find("patch #2") != std::string::npos);
    assert(refusedRecovery.error.find("overflows") != std::string::npos);
    assert(!malformed.editPatches(malformed.editTicket(),RemoveDocumentPatch{0},"pending removal").accepted());
    assert(malformed.project().patches.size() == 2 && malformed.binary().bytes() == malformedBytes);
    assert(malformed.revision() == malformedTicket.revision && malformed.projectUndoCount() == malformedHistory);

    auto pending = document.preparePatchEdit(document.editTicket(), UpsertDocumentPatch{ImageVA{4}, 0, {0x44}}, "pending");
    assert(pending.ready());
    assert(document.editAnnotations(document.editTicket(), SetDocumentComment{ImageVA{0}, "comment"}, "comment").applied());
    assert(!document.commitPatchEdit(std::move(pending)).accepted());
    assert(document.binary().bytes()[4] == 0x90);
    pending = document.preparePatchEdit(document.editTicket(), UpsertDocumentPatch{ImageVA{4}, 0, {0x44}}, "pending");
    const uint8_t direct = 0x99;
    assert(document.writeImage(8, &direct, 1) == 1);
    assert(!document.commitPatchEdit(std::move(pending)).accepted());

    // Named metadata changes do not replace byte ownership, retire workers or
    // increment the byte revision. Their history shares annotation chronology.
    const auto imageRevision = document.binary().imageRevision();
    const auto epoch = document.analysis().epoch();
    auto created = apply(CreateDocumentPatchSet{"Experiment", false});
    assert(created.applied() && created.createdPatchSetId != 0);
    const uint64_t setId = created.createdPatchSetId;
    const auto disabledEdit = apply(UpsertDocumentPatch{ImageVA{10}, setId, {0xAA}});
    assert(disabledEdit.applied() && disabledEdit.patchTransition && disabledEdit.patchTransition->image.capacity() == 0);
    assert(apply(RenameDocumentPatchSet{setId, "Renamed"}).applied());
    assert(document.binary().imageRevision() == imageRevision && document.analysis().epoch() == epoch);
    assert(!apply(CreateDocumentPatchSet{"renamed", true}).accepted());
    assert(!apply(DeleteEmptyDocumentPatchSet{setId}).accepted());
    assert(apply(EnableDocumentPatchSet{setId, true}).applied());
    assert(document.binary().bytes()[10] == 0xAA);
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    assert(document.binary().bytes()[10] == 0x90);
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    assert(document.project().patchSets.back().name == "Experiment");
    assert(document.replayProjectEdit(document.editTicket(), true).applied());

    BatchDocumentPatches batch;
    batch.writes = {{ImageVA{16}, 0, {0xEB}}, {ImageVA{64}, 0, {0xC3}}};
    batch.appendAffectedInOrder = true;
    batch.source = PjHotPatch{16, "C", "return;"};
    const auto beforeBatch = document.editTicket();
    const size_t beforeHistory = document.projectUndoCount();
    assert(apply(batch).applied());
    assert(document.revision() == beforeBatch.revision + 1 && document.projectUndoCount() == beforeHistory + 1);
    const auto& records = document.project().patches;
    assert(records[records.size() - 2].address == 16 && records.back().address == 64);
    assert(document.project().hotPatches.size() == 1);
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    assert(document.project().hotPatches.empty() && document.binary().bytes()[16] == 0x90);
    assert(document.replayProjectEdit(document.editTicket(), true).applied());
    const auto sourceTicket = document.editTicket();
    auto invalidSource = batch;
    invalidSource.source->source = std::string(kProjectJsonStringTokenBytes / 2 + 1, '\n');
    assert(!apply(invalidSource).accepted());
    invalidSource.source->source = "return;"; invalidSource.source->lang = std::string(65, 'x');
    assert(!apply(invalidSource).accepted());
    invalidSource.source->lang = "C"; invalidSource.source->source.clear();
    assert(!apply(invalidSource).accepted());
    assert(document.revision() == sourceTicket.revision && document.project().hotPatches.size() == 1);

    DocumentContext failing(DocumentId{12002}, "allocation", factory);
    std::puts("Document patch: allocation boundaries");
    load(failing);
    const DocumentPatchCommand command = UpsertDocumentPatch{ImageVA{0}, 0, {0xCC, 0xCC}};
    size_t failures = 0;
    for (ptrdiff_t allocation = 0; allocation < 200; ++allocation) {
        const auto ticket = failing.editTicket();
        const auto priorEpoch = failing.analysis().epoch();
        allocationFailure = allocation;
        auto prepared = failing.preparePatchEdit(ticket, command, "test");
        allocationFailure = -1;
        assert(failing.revision() == ticket.revision && failing.binary().imageRevision() == ticket.imageRevision);
        assert(failing.project().patches.empty() && failing.projectUndoCount() == 0);
        assert(failing.analysis().epoch() == priorEpoch && failing.binary().bytes()[0] == 0x90);
        if (!prepared.ready()) { ++failures; continue; }
        std::puts("Prepared; checking allocation-free commit");
        allocationFailure = 0;
        DocumentEditResult committed;
        try { committed = failing.commitPatchEdit(std::move(prepared)); }
        catch (const std::bad_alloc&) { std::fprintf(stderr, "Commit unexpectedly allocated\n"); std::abort(); }
        // A fully prepared commit performs no allocation, including history.
        assert(allocationFailure == 0);
        allocationFailure = -1;
        assert(committed.applied());
        break;
    }
    assert(failures > 10 && failing.project().patches.size() == 1);

    // Preserve supported large patches with an explicit prepared undo barrier.
    DocumentContext large(DocumentId{12003}, "large", factory);
    load(large, 5u * 1024u * 1024u);
    assert(large.editAnnotations(large.editTicket(), SetDocumentName{ImageVA{0}, "name"}, "name").applied());
    auto largePrepared = large.preparePatchEdit(large.editTicket(),
        UpsertDocumentPatch{ImageVA{0}, 0, std::vector<uint8_t>(5u * 1024u * 1024u, 0xCC)}, "large");
    assert(largePrepared.ready() && largePrepared.preview().historyBarrier);
    assert(large.projectUndoCount() == 1 && large.binary().bytes()[0] == 0x90);
    auto largeResult = large.commitPatchEdit(std::move(largePrepared));
    assert(largeResult.applied() && largeResult.historyBarrier && large.projectUndoCount() == 0);
    assert(large.binary().bytes().back() == 0xCC && large.project().names.at(0) == "name");
    checkAliases();
    checkSavedRecovery();
    std::printf("Document patch transactions passed (%zu allocation failure boundaries).\n", failures);
}
