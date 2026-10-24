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
    const char* engineName() const override { return "watch-test"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t, Instruction&) override { return false; }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};
static DocumentContext::DecoderFactory factory = [](const DecoderConfig&) { return std::make_unique<Decoder>(); };
static void load(DocumentContext& document, ProjectState project = {},
    DocumentInstallPersistence persistence = DocumentInstallPersistence::Ephemeral) {
    BinaryFile image; assert(image.loadRaw("watch.bin", 0)); project.hash = image.contentHash();
    assert(document.replaceImage(std::move(image), std::move(project), Engine::Zydis, Arch::X64, persistence));
}
int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    { std::ofstream file("watch.bin", std::ios::binary); const std::string bytes(512, '\x90'); file.write(bytes.data(), bytes.size()); }
    ProjectState initial; initial.notes = "notes remain";
    initial.watches = {"rax", "invalid ???", "rax", std::string(4096, 'x')};
    DocumentContext document(DocumentId{16401}, "watches", factory); load(document, initial);
    const auto before = SerializeProject(document.project()); const auto ticket = document.editTicket();
    const auto generation = document.watchGeneration(), epoch = document.analysis().epoch();
    const auto* unchangedString = document.project().watches.back().data();
    const DocumentAnalystMetadataCommand append = AppendDocumentWatch{"rax"};
    auto prepared = document.prepareAnalystMetadata(ticket, append, "add watch");
    assert(prepared.ready() && SerializeProject(document.project()) == before);
    allocationFailure = 0; auto result = document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(result.applied() && result.domains == DocumentWatches && document.watchGeneration() == generation + 1);
    assert(document.revision() == ticket.revision + 1 && document.binary().imageRevision() == ticket.imageRevision && document.analysis().epoch() == epoch);
    assert(document.project().watches.size() == 5 && document.project().watches[2] == "rax" && document.project().watches.back() == "rax");
    assert(document.project().watches[3].data() == unchangedString);
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && SerializeProject(document.project()) == before);
    const auto redoTicket = document.editTicket();
    assert(document.editAnalystMetadata(redoTicket, AppendDocumentWatch{""}, "empty").status == DocumentEditStatus::Unchanged);
    assert(!document.editAnalystMetadata(redoTicket, RemoveDocumentWatch{1,"rax"}, "wrong row").accepted());
    assert(!document.editAnalystMetadata(redoTicket, RemoveDocumentWatch{99,"rax"}, "missing row").accepted());
    assert(document.revision() == redoTicket.revision && document.projectRedoCount() == 1);
    assert(document.projectUndoCount() == 0 && document.projectRedoCount() == 1 && document.revision() == redoTicket.revision);
    assert(document.replayProjectEdit(document.editTicket(), true).applied());
    assert(document.editAnalystMetadata(document.editTicket(), RemoveDocumentWatch{1,"invalid ???"}, "remove invalid").applied());
    assert((document.project().watches == std::vector<std::string>{"rax","rax",std::string(4096,'x'),"rax"}));
    assert(document.replayProjectEdit(document.editTicket(), false).applied() && document.project().watches[1] == "invalid ???");
    const auto notesGeneration = document.watchGeneration();
    assert(document.editAnalystMetadata(document.editTicket(), SetDocumentNotes{"other notes",{}}, "notes").applied());
    assert(document.watchGeneration() == notesGeneration);
    prepared = document.prepareAnalystMetadata(document.editTicket(), append, "stale");
    assert(document.editAnnotations(document.editTicket(), SetDocumentComment{ImageVA{0},"external"}, "external").applied());
    const auto staleState = SerializeProject(document.project());
    allocationFailure = 0; result = document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(!result.accepted() && SerializeProject(document.project()) == staleState);
    prepared = document.prepareAnalystMetadata(document.editTicket(), append, "byte stale");
    const uint8_t changed = 0xC3; assert(document.writeImage(0,&changed,1) == 1);
    assert(!document.commitAnalystMetadata(std::move(prepared)).accepted());
    load(document, initial);
    const DocumentAnalystMetadataCommand longAppend = AppendDocumentWatch{std::string(4096,'?')};
    size_t faults = 0;
    for (ptrdiff_t at=0; at<128; ++at) {
        allocationFailure = at; auto attempt = document.prepareAnalystMetadata(document.editTicket(), longAppend, "faulted watch");
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        assert(SerializeProject(document.project()) == before && document.projectUndoCount() == 0);
        if (attempt.ready()) { assert(!consumed); break; }
        assert(consumed); ++faults;
    }
    assert(faults > 10 && faults < 128); std::printf("Watch preparation: %zu allocation faults\n", faults);
    assert(document.editAnalystMetadata(document.editTicket(), longAppend, "watch").applied());
    const auto watchState = SerializeProject(document.project()); const auto replayTicket = document.editTicket();
    faults = 0;
    for (ptrdiff_t at=0; at<128; ++at) {
        allocationFailure = at; result = document.replayProjectEdit(replayTicket, false);
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        if (result.applied()) { assert(!consumed); break; }
        assert(consumed && SerializeProject(document.project()) == watchState && document.revision() == replayTicket.revision); ++faults;
    }
    assert(faults > 1 && faults < 128 && SerializeProject(document.project()) == before);
    std::printf("Watch replay: %zu allocation faults\n", faults);
    assert(!document.editAnalystMetadata(document.editTicket(), AppendDocumentWatch{std::string(4097,'x')}, "too long").accepted());
    assert(document.projectRedoCount() == 1);
    ProjectState full; full.watches.assign(kDocumentWatchEntries,"rax"); load(document,full);
    const auto fullState = SerializeProject(document.project());
    assert(!document.editAnalystMetadata(document.editTicket(), append, "overload").accepted());
    assert(SerializeProject(document.project()) == fullState && document.projectUndoCount() == 0);
    assert(document.editAnalystMetadata(document.editTicket(), RemoveDocumentWatch{2048,"rax"}, "remove middle").applied());
    assert(document.replayProjectEdit(document.editTicket(),false).applied() && SerializeProject(document.project()) == fullState);
    load(document, initial);
    prepared = document.prepareAnalystMetadata(document.editTicket(), append, std::string(kDocumentHistoryBytes,'L'));
    assert(prepared.ready() && prepared.preview().historyBarrier);
    allocationFailure = 0; result = document.commitAnalystMetadata(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(result.applied() && document.projectUndoCount() == 0 && document.projectRedoCount() == 0);
    DocumentContext durable(DocumentId{16402},"durable watches",factory);
    load(durable, initial, DocumentInstallPersistence::RequiresInitialSave);
    bool failSave = true; std::string saved;
    durable.setSaveCallback([&](const BinaryFile&,const ProjectState& project,std::string& error){
        if(failSave){error="fixture disk failure";return false;} saved=SerializeProject(project);return true;
    });
    assert(durable.editAnalystMetadata(durable.editTicket(), AppendDocumentWatch{"invalid [\"\n"}, "escaped watch").applied());
    assert(!durable.flush() && durable.dirty());
    BinaryFile replacement; assert(replacement.loadRaw("watch.bin",0));
    assert(!durable.replaceImage(std::move(replacement),{},Engine::Zydis,Arch::X64,DocumentInstallPersistence::Ephemeral));
    failSave=false; assert(durable.flush() && !durable.dirty());
    ProjectState roundtrip; assert(DeserializeProject(saved,roundtrip) && roundtrip.watches == durable.project().watches);
    assert(durable.replayProjectEdit(durable.editTicket(),false).applied() && durable.flush());
    assert(DeserializeProject(saved,roundtrip) && roundtrip.watches == initial.watches);
    assert(durable.replayProjectEdit(durable.editTicket(),true).applied() && durable.flush());
    assert(DeserializeProject(saved,roundtrip) && roundtrip.watches.back() == "invalid [\"\n");
    std::puts("document_watch_test: passed");
}
