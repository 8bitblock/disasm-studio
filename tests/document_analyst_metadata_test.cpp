#include "Core/DocumentContext.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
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
    const char* engineName() const override { return "metadata-test"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t, Instruction&) override { return false; }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};
static DocumentContext::DecoderFactory factory = [](const DecoderConfig&) { return std::make_unique<Decoder>(); };
static void load(DocumentContext& document, ProjectState project = {},
    DocumentInstallPersistence persistence = DocumentInstallPersistence::Ephemeral) {
    BinaryFile image; assert(image.loadRaw("metadata.bin", 0));
    project.hash = image.contentHash();
    assert(document.replaceImage(std::move(image), std::move(project), Engine::Zydis, Arch::X64, persistence));
}
int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    assert(argc > 0 && argv[0] && *argv[0]);
    std::filesystem::current_path(std::filesystem::absolute(argv[0]).parent_path());
    { std::ofstream file("metadata.bin", std::ios::binary); const std::string bytes(512, '\x90'); file.write(bytes.data(), bytes.size()); }
    DocumentContext document(DocumentId{16301}, "metadata", factory);
    ProjectState initial; initial.notes = "initial notes";
    initial.algorithmLabels[64] = std::string(100, 'X');
    initial.algorithmLabels[UINT64_MAX] = "old unmapped label";
    load(document, initial);
    const auto before = SerializeProject(document.project());
    const auto* untouched = document.project().algorithmLabels.at(64).data();
    BatchDocumentAlgorithmLabels batch{{SetDocumentAlgorithmLabel{ImageVA{0}, "first"},
        SetDocumentAlgorithmLabel{ImageVA{1}, "removed"}, SetDocumentAlgorithmLabel{ImageVA{0}, "last"},
        ClearDocumentAlgorithmLabel{ImageVA{1}}, ClearDocumentAlgorithmLabel{ImageVA{UINT64_MAX}}}};
    const auto ticket = document.editTicket(); const auto epoch = document.analysis().epoch();
    auto prepared = document.prepareAnalystMetadata(ticket, batch, "labels");
    assert(prepared.ready() && SerializeProject(document.project()) == before);
    allocationFailure = 0; auto result = document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(result.applied() && result.domains == DocumentAlgorithmLabels);
    assert(document.revision() == ticket.revision + 1 && document.analysis().epoch() == epoch);
    assert(document.binary().imageRevision() == ticket.imageRevision);
    assert(document.project().algorithmLabels.at(0) == "last" && !document.project().algorithmLabels.contains(1));
    assert(document.project().algorithmLabels.at(64).data() == untouched);
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && SerializeProject(document.project()) == before);
    assert(document.editAnalystMetadata(document.editTicket(), ClearDocumentAlgorithmLabel{ImageVA{50}}, "no-op").status == DocumentEditStatus::Unchanged);
    assert(document.projectRedoCount() == 1);
    assert(!document.editAnalystMetadata(document.editTicket(), SetDocumentAlgorithmLabel{ImageVA{512}, "outside"}, "outside").accepted());
    assert(document.projectRedoCount() == 1 && SerializeProject(document.project()) == before);
    auto session = document.beginNotesSession();
    assert(document.editAnalystMetadata(document.editTicket(), SetDocumentNotes{"first edit", session}, "notes").applied());
    assert(document.editAnalystMetadata(document.editTicket(), SetDocumentNotes{"second edit", session}, "notes").applied());
    assert(document.projectUndoCount() == 1 && document.projectRedoCount() == 0);
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && document.project().notes == initial.notes);
    assert(document.replayProjectEdit(document.editTicket(), true).applied() && document.project().notes == "second edit");
    assert(document.editAnalystMetadata(document.editTicket(), SetDocumentNotes{"after redo", session}, "new group after history").applied());
    assert(document.projectUndoCount() == 2);
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && document.project().notes == "second edit");
    load(document, initial); session = document.beginNotesSession();
    assert(document.editAnalystMetadata(document.editTicket(), SetDocumentNotes{"temporary", session}, "notes").applied());
    assert(document.editAnalystMetadata(document.editTicket(), SetDocumentNotes{initial.notes, session}, "notes").applied());
    assert(document.projectUndoCount() == 0 && SerializeProject(document.project()) == before);
    auto stale = document.prepareAnalystMetadata(document.editTicket(), batch, "stale");
    assert(document.editAnnotations(document.editTicket(), SetDocumentComment{ImageVA{2}, "external"}, "external").applied());
    allocationFailure = 0; result = document.commitAnalystMetadata(std::move(stale));
    assert(allocationFailure == 0); allocationFailure = -1; assert(!result.accepted());
    DocumentContext other(DocumentId{16302}, "other", factory); load(other);
    assert(!other.editAnalystMetadata(other.editTicket(), SetDocumentNotes{"wrong owner", session}, "wrong session").accepted());
    auto bytesStale = document.prepareAnalystMetadata(document.editTicket(), SetDocumentNotes{"stale byte owner", {}}, "stale bytes");
    const uint8_t changed = 0xC3; assert(document.writeImage(0, &changed, 1) == 1);
    assert(!document.commitAnalystMetadata(std::move(bytesStale)).accepted());
    load(document, initial);
    const auto stable = document.editTicket(); size_t faults = 0;
    const DocumentAnalystMetadataCommand batchCommand = batch;
    for (ptrdiff_t at = 0; at < 256; ++at) {
        allocationFailure = at; auto attempt = document.prepareAnalystMetadata(stable, batchCommand, "faulted labels");
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        assert(SerializeProject(document.project()) == before && document.revision() == stable.revision && !document.projectUndoCount());
        if (attempt.ready()) { assert(!consumed); break; }
        assert(consumed); ++faults;
    }
    assert(faults > 10 && faults < 256);
    std::printf("Analyst metadata labels: %zu preparation faults\n", faults);
    const SetDocumentNotes notes{std::string(20000, 'N') + "\nUTF8: \xCE\xA9", document.beginNotesSession()};
    const DocumentAnalystMetadataCommand notesCommand = notes;
    faults = 0;
    for (ptrdiff_t at = 0; at < 128; ++at) {
        allocationFailure = at; auto attempt = document.prepareAnalystMetadata(stable, notesCommand, "faulted notes");
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        assert(SerializeProject(document.project()) == before && document.revision() == stable.revision);
        if (attempt.ready()) { assert(!consumed); break; }
        assert(consumed); ++faults;
    }
    assert(faults > 3 && faults < 128);
    std::printf("Analyst metadata notes: %zu preparation faults\n", faults);
    prepared = document.prepareAnalystMetadata(stable, notes, "notes");
    assert(prepared.ready()); allocationFailure = 0; result = document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1; assert(result.applied());
    const auto notesState = SerializeProject(document.project()); const auto replayTicket = document.editTicket();
    faults = 0;
    for (ptrdiff_t at = 0; at < 128; ++at) {
        allocationFailure = at; result = document.replayProjectEdit(replayTicket, false);
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        if (result.applied()) { assert(!consumed); break; }
        assert(consumed && SerializeProject(document.project()) == notesState && document.revision() == replayTicket.revision); ++faults;
    }
    assert(faults > 1 && faults < 128 && SerializeProject(document.project()) == before);
    std::printf("Analyst metadata notes: %zu replay faults\n", faults);
    assert(!document.editAnalystMetadata(document.editTicket(), SetDocumentNotes{std::string(kProjectJsonStringTokenBytes / 2 + 1, '\n'), {}}, "encoded overflow").accepted());
    BatchDocumentAlgorithmLabels overloaded; overloaded.operations.resize(kDocumentAnnotationEntries + 1);
    assert(!document.editAnalystMetadata(document.editTicket(), overloaded, "too many").accepted());
    assert(document.projectRedoCount() == 1);
    prepared = document.prepareAnalystMetadata(document.editTicket(), batch, std::string(kDocumentHistoryBytes, 'L'));
    assert(prepared.ready() && prepared.preview().historyBarrier);
    allocationFailure = 0; result = document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(result.applied() && !document.projectUndoCount() && !document.projectRedoCount());
    ProjectState reopened; assert(DeserializeProject(SerializeProject(document.project()), reopened));
    assert(reopened.notes == initial.notes && reopened.algorithmLabels == document.project().algorithmLabels);
    DocumentContext durable(DocumentId{16303}, "durable metadata", factory);
    load(durable, initial, DocumentInstallPersistence::RequiresInitialSave);
    bool failSave = true; std::string saved;
    durable.setSaveCallback([&](const BinaryFile&, const ProjectState& project, std::string& error) {
        if (failSave) { error = "fixture disk failure"; return false; }
        saved = SerializeProject(project); return true;
    });
    assert(durable.editAnalystMetadata(durable.editTicket(), batch, "durable labels").applied());
    assert(durable.editAnalystMetadata(durable.editTicket(), SetDocumentNotes{"durable notes", {}}, "durable notes").applied());
    assert(!durable.flush() && durable.dirty());
    BinaryFile replacement; assert(replacement.loadRaw("metadata.bin", 0));
    assert(!durable.replaceImage(std::move(replacement), {}, Engine::Zydis, Arch::X64, DocumentInstallPersistence::Ephemeral));
    failSave = false; assert(durable.flush() && !durable.dirty());
    assert(DeserializeProject(saved, reopened) && reopened.notes == "durable notes" && reopened.algorithmLabels.at(0) == "last");
    assert(durable.replayProjectEdit(durable.editTicket(), false).applied() && durable.dirty());
    assert(durable.flush() && DeserializeProject(saved, reopened) && reopened.notes == initial.notes);
    assert(durable.replayProjectEdit(durable.editTicket(), true).applied() && durable.flush());
    assert(DeserializeProject(saved, reopened) && reopened.notes == "durable notes");
    // Scoped value names share ordered sparse history with the other analyst
    // metadata. An inactive anchor remains saved and can be reset explicitly.
    auto anchor = [](uint64_t address, uint64_t fingerprint) {
        ValueAnnotationAnchor result;
        result.functionVA = 0; result.definitionVA = address; result.definitionValid = true;
        result.architecture = Arch::X64; result.storage = "rax"; result.widthBits = 64;
        result.fingerprint = fingerprint; return result;
    };
    ProjectState values;
    values.valueAnnotations = {{anchor(0, 1), std::string(40, 'a')},
        {anchor(8, 2), std::string(40, 'b')}, {anchor(UINT64_MAX, 3), "inactive"}};
    load(document, values);
    const auto valuesBefore = SerializeProject(document.project());
    const auto* preservedName = document.project().valueAnnotations[1].name.data();
    const DocumentAnalystMetadataCommand rename = SetDocumentValueAnnotation{anchor(0, 1), std::string(64, 'c')};
    const auto valuesTicket = document.editTicket(); const auto valuesEpoch = document.analysis().epoch();
    faults = 0;
    for (ptrdiff_t at = 0; at < 128; ++at) {
        allocationFailure = at; auto attempt = document.prepareAnalystMetadata(valuesTicket, rename, "name value");
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        assert(SerializeProject(document.project()) == valuesBefore && document.projectUndoCount() == 0);
        if (attempt.ready()) { assert(!consumed); prepared = std::move(attempt); break; }
        assert(consumed); ++faults;
    }
    assert(prepared.ready() && faults > 5 && faults < 128);
    std::printf("Value annotation: %zu preparation faults\n", faults);
    allocationFailure = 0; result = document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(result.applied() && result.domains == DocumentValueAnnotations);
    assert(document.revision() == valuesTicket.revision + 1 && document.analysis().epoch() == valuesEpoch);
    assert(document.project().valueAnnotations[1].name.data() == preservedName);
    assert(document.project().valueAnnotations.back().name == "inactive");
    assert(document.projectUndoCount() == 1 && document.nextProjectEdit(false)->retainedBytes < 4096);
    const auto valuesChanged = SerializeProject(document.project()); const auto changedTicket = document.editTicket();
    faults = 0;
    for (ptrdiff_t at = 0; at < 128; ++at) {
        allocationFailure = at; result = document.replayProjectEdit(changedTicket, false);
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        if (result.applied()) { assert(!consumed); break; }
        assert(consumed && SerializeProject(document.project()) == valuesChanged && document.revision() == changedTicket.revision);
        ++faults;
    }
    assert(faults > 1 && faults < 128 && SerializeProject(document.project()) == valuesBefore);
    std::printf("Value annotation: %zu replay faults\n", faults);
    const auto unchangedTicket = document.editTicket();
    assert(document.editAnalystMetadata(unchangedTicket,
        SetDocumentValueAnnotation{anchor(0, 1), std::string(40, 'a')}, "same").status == DocumentEditStatus::Unchanged);
    assert(document.projectRedoCount() == 1 && document.revision() == unchangedTicket.revision);
    assert(!document.editAnalystMetadata(unchangedTicket, SetDocumentValueAnnotation{anchor(0, 1), "for"}, "reserved").accepted());
    assert(!document.editAnalystMetadata(unchangedTicket, SetDocumentValueAnnotation{anchor(0, 1), std::string(65, 'x')}, "too long").accepted());
    assert(!document.editAnalystMetadata(unchangedTicket, SetDocumentValueAnnotation{anchor(UINT64_MAX, 3), "renamed"}, "unmapped").accepted());
    auto foreign = anchor(8, 9); foreign.architecture = Arch::X86;
    assert(!document.editAnalystMetadata(unchangedTicket, SetDocumentValueAnnotation{foreign, "wrong_arch"}, "decoder").accepted());
    assert(document.editAnalystMetadata(unchangedTicket, SetDocumentValueAnnotation{anchor(UINT64_MAX, 3), ""}, "reset inactive").applied());
    assert(document.project().valueAnnotations.size() == 2);
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && SerializeProject(document.project()) == valuesBefore);
    assert(document.editAnalystMetadata(document.editTicket(), SetDocumentValueAnnotation{anchor(32, 4), "added"}, "append").applied());
    assert(document.project().valueAnnotations.back().anchor == anchor(32, 4));
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && SerializeProject(document.project()) == valuesBefore);
    prepared = document.prepareAnalystMetadata(document.editTicket(), rename, "stale name");
    assert(document.editAnalystMetadata(document.editTicket(), SetDocumentNotes{"intervening notes", {}}, "notes").applied());
    const auto withNotes = SerializeProject(document.project());
    allocationFailure = 0; result = document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(!result.accepted() && SerializeProject(document.project()) == withNotes);
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && SerializeProject(document.project()) == valuesBefore);
    prepared = document.prepareAnalystMetadata(document.editTicket(), rename, "stale image");
    const uint8_t replacementByte = 0xc3; assert(document.writeImage(0, &replacementByte, 1) == 1);
    assert(!document.commitAnalystMetadata(std::move(prepared)).accepted());
    assert(durable.editAnalystMetadata(durable.editTicket(), SetDocumentValueAnnotation{anchor(0, 1), "saved_value"}, "durable alias").applied());
    failSave = true; assert(!durable.flush() && durable.dirty());
    failSave = false; assert(durable.flush() && DeserializeProject(saved, reopened));
    assert(reopened.valueAnnotations.size() == 1 && reopened.valueAnnotations[0].name == "saved_value");
    assert(durable.replayProjectEdit(durable.editTicket(), false).applied() && durable.flush());
    assert(DeserializeProject(saved, reopened) && reopened.valueAnnotations.empty());
    bool nestedValueRefused=false;
    durable.setSaveCallback([&](const auto&,const auto&,std::string&) {
        nestedValueRefused=!durable.editAnalystMetadata(durable.editTicket(),
            SetDocumentValueAnnotation{anchor(0,1),"nested_value"},"nested value").accepted();
        assert(durable.project().valueAnnotations.empty());return true;
    });
    TypeDefinition type;type.id=1;type.name="saved_type";
    assert(durable.editTypes(durable.editTicket(),UpsertDocumentTypeDefinition{type},"save type",true).applied());
    assert(nestedValueRefused&&durable.project().valueAnnotations.empty());
    durable.setSaveCallback([](const auto&,const auto&,std::string&){return true;});
    // A prepared Notes continuation cannot pop a coalesced entry after clear.
    load(document,initial);session=document.beginNotesSession();
    assert(document.editAnalystMetadata(document.editTicket(),SetDocumentNotes{"first",session},"notes").applied());
    auto retiredGroup=document.prepareAnalystMetadata(document.editTicket(),SetDocumentNotes{"second",session},"notes");
    assert(retiredGroup.ready());
    const auto beforeRetirement=SerializeProject(document.project());
    const auto retirementRevision=document.revision();
    document.clearProjectHistory();
    allocationFailure=0;auto retiredResult=document.commitAnalystMetadata(std::move(retiredGroup));
    assert(allocationFailure==0);allocationFailure=-1;
    assert(!retiredResult.accepted()&&document.revision()==retirementRevision);
    assert(SerializeProject(document.project())==beforeRetirement&&document.projectUndoCount()==0&&document.projectRedoCount()==0);
    assert(document.editAnalystMetadata(document.editTicket(),SetDocumentNotes{"fresh",session},"notes after clear").applied());
    assert(document.replayProjectEdit(document.editTicket(),false).applied()&&document.project().notes=="first");
    // Notebook changes use the same prepared transaction, bounded history and
    // exact FILE ownership rules as the other analyst metadata domains.
    DocumentContext notebook(DocumentId{16304}, "notebook", factory);
    load(notebook);
    NotebookEntry question;
    question.id = 1; question.question = std::string(100, 'Q');
    question.evidence.push_back({notebook.project().hash, 0, "entry", {0x90, 0x90}});
    auto notebookPrepared = notebook.prepareAnalystMetadata(notebook.editTicket(),
        SetDocumentNotebookEntry{question.id, question}, "new question");
    assert(notebookPrepared.ready() && notebook.project().investigations.empty());
    allocationFailure = 0;
    result = notebook.commitAnalystMetadata(std::move(notebookPrepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(result.applied() && result.domains == DocumentInvestigations);
    assert(notebook.project().investigations == std::vector<NotebookEntry>{question});
    const auto* questionStorage = notebook.project().investigations[0].question.data();
    NotebookEntry second; second.id = 2; second.question = "Second question";
    assert(notebook.editAnalystMetadata(notebook.editTicket(), SetDocumentNotebookEntry{2, second}, "second").applied());
    assert(notebook.project().investigations[0].question.data() == questionStorage);
    assert(notebook.replayProjectEdit(notebook.editTicket(), false).applied());
    assert(notebook.project().investigations == std::vector<NotebookEntry>{question});
    assert(notebook.replayProjectEdit(notebook.editTicket(), true).applied());
    auto forged = question; forged.evidence[0].projectHash++;
    assert(!notebook.editAnalystMetadata(notebook.editTicket(), SetDocumentNotebookEntry{1, forged}, "foreign").accepted());
    forged = question; forged.evidence[0].bytes[0] = 0xC3;
    assert(!notebook.editAnalystMetadata(notebook.editTicket(), SetDocumentNotebookEntry{1, forged}, "forged").accepted());
    assert(notebook.writeImage(0, &replacementByte, 1) == 1);
    auto annotated = question; annotated.verification = "Saved FILE bytes changed; recheck the verdict.";
    assert(notebook.editAnalystMetadata(notebook.editTicket(), SetDocumentNotebookEntry{1, annotated}, "annotate stale evidence").applied());
    assert(notebook.project().investigations[0].evidence[0].bytes[0] == 0x90);
    const auto beforeNotebookDelete = SerializeProject(notebook.project());
    assert(notebook.editAnalystMetadata(notebook.editTicket(), SetDocumentNotebookEntry{1, {}}, "delete").applied());
    assert(notebook.project().investigations.size() == 1 && notebook.project().investigations[0].id == 2);
    assert(notebook.replayProjectEdit(notebook.editTicket(), false).applied());
    assert(SerializeProject(notebook.project()) == beforeNotebookDelete);
    assert(notebook.editAnalystMetadata(notebook.editTicket(), SetDocumentNotebookEntry{99, {}}, "missing").status == DocumentEditStatus::Unchanged);
    annotated.hypothesis = std::string(150, 'H');
    const DocumentAnalystMetadataCommand notebookCommand = SetDocumentNotebookEntry{1, annotated};
    const auto stableNotebookTicket = notebook.editTicket();
    size_t notebookFaults = 0;
    for (ptrdiff_t at = 0; at < 128; ++at) {
        allocationFailure = at;
        auto attempt = notebook.prepareAnalystMetadata(stableNotebookTicket, notebookCommand, "notebook");
        allocationFailure = -1;
        assert(SerializeProject(notebook.project()) == beforeNotebookDelete);
        assert(notebook.revision() == stableNotebookTicket.revision);
        if (attempt.ready()) break;
        ++notebookFaults;
    }
    assert(notebookFaults > 5 && notebookFaults < 128);
    notebookPrepared = notebook.prepareAnalystMetadata(notebook.editTicket(), notebookCommand, "stale notebook");
    assert(notebookPrepared.ready());
    assert(notebook.editAnalystMetadata(notebook.editTicket(), SetDocumentNotes{"other domain", {}}, "notes").applied());
    allocationFailure = 0; result = notebook.commitAnalystMetadata(std::move(notebookPrepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(!result.accepted() && notebook.project().investigations[0].hypothesis.empty());
    load(durable, {}, DocumentInstallPersistence::DurableSnapshot);
    durable.setSaveCallback([&](const BinaryFile&, const ProjectState& project, std::string&) {
        saved = SerializeProject(project); return true;
    });
    question.evidence[0].projectHash = durable.project().hash;
    assert(durable.editAnalystMetadata(durable.editTicket(), SetDocumentNotebookEntry{1, question}, "durable notebook").applied());
    assert(durable.flush() && DeserializeProject(saved, reopened));
    assert(reopened.investigations == std::vector<NotebookEntry>{question});
    std::puts("document_analyst_metadata_test: passed");
}
