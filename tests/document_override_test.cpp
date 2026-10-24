#include "Core/DocumentContext.h"
#include <cassert>
#include <cstdlib>
#include <cstdio>
#include <new>
#include <type_traits>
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
    const char* engineName() const override { return "override-test"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t, Instruction&) override { return false; }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};
static DocumentContext::DecoderFactory factory = [](const DecoderConfig&) { return std::make_unique<Decoder>(); };
static void load(DocumentContext& document, ProjectState project = {}, size_t size = 512) {
    BinaryFile image;
    assert(image.loadFromMemory(std::vector<uint8_t>(size, 0x90), 0, "override-test"));
    project.hash = image.contentHash();
    assert(document.replaceImage(std::move(image), std::move(project), Engine::Zydis, Arch::X64,
        DocumentInstallPersistence::Ephemeral));
}
static PjFunctionOverride definition(uint64_t address = 0) {
    return {address, PjFunctionAction::Define, true, 16, PjOverrideBool::True,
        "__fastcall", "int __fastcall sample(int argument)", PjFunctionMode::Unspecified};
}
static BatchDocumentOverrides combined() {
    BatchDocumentOverrides command;
    command.operations.push_back(SetDocumentFunctionOverride{ImageVA{0}, definition()});
    command.operations.push_back(SetDocumentDataOverride{ImageVA{32}, 24, PjDataKind::PointerTable, "retained pointer type"});
    return command;
}
int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::set_terminate([] {
        try { if (std::current_exception()) std::rethrow_exception(std::current_exception()); }
        catch (const std::exception& error) { std::fprintf(stderr, "override test terminate: %s\n", error.what()); }
        catch (...) { std::fputs("override test: unknown terminate\n", stderr); }
        std::abort();
    });
    std::puts("document_override_test: initial prepared commit");
    static_assert(!std::is_constructible_v<ImageVA, RuntimeVA>);
    DocumentContext document(DocumentId{15101}, "overrides", factory);
    load(document);
    const auto initial = document.editTicket();
    const auto initialEpoch = document.analysis().epoch();
    document.navigation().navigateTo(ImageVA{0}, DocumentView::Assembly);
    auto prepared = document.prepareOverrideEdit(initial, combined(), "combined editor");
    assert(prepared.ready() && document.project().functionOverrides.empty());
    allocationFailure = 0;
    auto result = document.commitOverrideEdit(std::move(prepared));
    assert(allocationFailure == 0); allocationFailure = -1;
    std::puts("document_override_test: initial commit complete");
    assert(result.applied() && result.domains == DocumentOverrides && !result.historyBarrier);
    assert(document.revision() == initial.revision + 1 && document.binary().imageRevision() == initial.imageRevision);
    assert(document.analysis().epoch() == initialEpoch + 1 && document.projectUndoCount() == 1);
    assert(document.navigation().current().valid());
    assert(document.project().functionOverrides[0].prototype == definition().prototype);
    assert(document.project().dataOverrides[0].size == 24);
    const auto populated = SerializeProject(document.project());
    std::puts("document_override_test: quick decisions");
    const auto defined = document.editTicket();
    const auto generation = document.overrideGeneration();
    assert(document.editOverrides(defined, DefineDocumentFunction{ImageVA{0}}, "same define").status == DocumentEditStatus::Unchanged);
    assert(document.revision() == defined.revision && document.overrideGeneration() == generation);
    assert(document.editOverrides(defined, UndefineDocumentFunction{ImageVA{0}}, "undefine").applied());
    const auto& suppressed = document.project().functionOverrides[0];
    assert(suppressed.action == PjFunctionAction::Undefine && suppressed.prototype.empty() && suppressed.callingConvention.empty());
    assert(!suppressed.exactExtentValid && !suppressed.exactSize && suppressed.noreturn == PjOverrideBool::Unspecified);
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    assert(SerializeProject(document.project()) == populated && document.projectRedoCount() == 1);
    assert(document.editOverrides(document.editTicket(), combined(), "same editor").status == DocumentEditStatus::Unchanged);
    assert(document.projectRedoCount() == 1);
    assert(document.editOverrides(document.editTicket(), SetDocumentDataOverride{ImageVA{505}, 16}, "unmapped").status == DocumentEditStatus::Rejected);
    assert(document.projectRedoCount() == 1 && SerializeProject(document.project()) == populated);
    BatchDocumentOverrides invalid = combined();
    invalid.operations[0] = UndefineDocumentFunction{ImageVA{0}};
    invalid.operations.push_back(SetDocumentDataOverride{ImageVA{UINT64_MAX}, 1});
    assert(!document.editOverrides(document.editTicket(), invalid, "atomic invalid").accepted());
    assert(SerializeProject(document.project()) == populated);
    for (auto bad : {definition(500), definition()}) {
        if (!bad.address) bad.callingConvention.assign(65, 'x');
        assert(!document.editOverrides(document.editTicket(), SetDocumentFunctionOverride{ImageVA{bad.address}, bad}, "bad").accepted());
    }
    auto badPrototype = definition(); badPrototype.prototype = "not a function";
    assert(!document.editOverrides(document.editTicket(), SetDocumentFunctionOverride{ImageVA{0}, badPrototype}, "bad prototype").accepted());
    auto conflict = definition(); conflict.callingConvention = "stdcall";
    assert(!document.editOverrides(document.editTicket(), SetDocumentFunctionOverride{ImageVA{0}, conflict}, "conflicting convention").accepted());
    auto stale = document.prepareOverrideEdit(document.editTicket(), UndefineDocumentFunction{ImageVA{0}}, "stale");
    assert(stale.ready());
    assert(document.editAnnotations(document.editTicket(), SetDocumentComment{ImageVA{0}, "newer"}, "comment").applied());
    assert(!document.commitOverrideEdit(std::move(stale)).accepted());
    DocumentContext other(DocumentId{15102}, "other", factory); load(other);
    auto cross = document.prepareOverrideEdit(document.editTicket(), UndefineDocumentFunction{ImageVA{0}}, "cross");
    assert(!other.commitOverrideEdit(std::move(cross)).accepted());
    auto changedImage = document.prepareOverrideEdit(document.editTicket(), UndefineDocumentFunction{ImageVA{0}}, "image");
    const uint8_t byte = 0xC3; assert(document.writeImage(100, &byte, 1) == 1);
    assert(!document.commitOverrideEdit(std::move(changedImage)).accepted());
    auto replacedImage = document.prepareOverrideEdit(document.editTicket(), UndefineDocumentFunction{ImageVA{0}}, "replacement");
    load(document);
    assert(!document.commitOverrideEdit(std::move(replacedImage)).accepted());

    // Replacing overlaps removes complete old spans and restores exact ordering.
    std::puts("document_override_test: overlap/history");
    ProjectState old;
    old.dataOverrides = {{90, 2, PjDataKind::Code, "untouched label with retained allocation"},
        {30, 8, PjDataKind::Data, "left"}, {42, 8, PjDataKind::String, "right"}};
    old.functionOverrides = {definition(200)};
    load(document, old);
    const char* untouched = document.project().dataOverrides[0].type.data();
    assert(document.editOverrides(document.editTicket(), SetDocumentDataOverride{ImageVA{34}, 12, PjDataKind::JumpTable, "new"}, "overlap").applied());
    assert(document.project().dataOverrides.size() == 2 && document.project().dataOverrides[0].type.data() == untouched);
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    assert(document.project().dataOverrides.size() == 3 && document.project().dataOverrides[1].address == 30 && document.project().dataOverrides[2].address == 42);
    assert(document.project().dataOverrides[0].type.data() == untouched);
    assert(document.replayProjectEdit(document.editTicket(), true).applied());
    assert(document.editOverrides(document.editTicket(), ClearDocumentDataOverride{ImageVA{40}}, "clear containing").applied());
    assert(document.project().dataOverrides.size() == 1);
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    ProjectState roundtrip;
    assert(DeserializeProject(SerializeProject(document.project()), roundtrip));
    assert(roundtrip.functionOverrides.size() == 1 && roundtrip.dataOverrides.size() == 2);
    // Net no-op batches retain redo and do not retire analysis.
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    const auto beforeNoop = document.editTicket(); const auto redoBefore = document.projectRedoCount();
    BatchDocumentOverrides netNoop;
    netNoop.operations.push_back(DefineDocumentFunction{ImageVA{0}});
    netNoop.operations.push_back(SetDocumentFunctionOverride{ImageVA{0}, {}});
    assert(document.editOverrides(beforeNoop, netNoop, "net no-op").status == DocumentEditStatus::Unchanged);
    assert(document.revision() == beforeNoop.revision && document.projectRedoCount() == redoBefore);

    DocumentContext persisted(DocumentId{15103}, "persisted", factory);
    std::puts("document_override_test: persistence");
    BinaryFile durableImage; assert(durableImage.loadFromMemory(std::vector<uint8_t>(512, 0x90), 0, "durable override"));
    ProjectState durableProject; durableProject.hash = durableImage.contentHash();
    assert(persisted.replaceImage(std::move(durableImage), durableProject, Engine::Zydis, Arch::X64,
        DocumentInstallPersistence::RequiresInitialSave));
    bool failSave = true; std::string saved;
    persisted.setSaveCallback([&](const BinaryFile&, const ProjectState& project, std::string& error) {
        if (failSave) { error = "fixture disk failure"; return false; }
        saved = SerializeProject(project); return true;
    });
    assert(persisted.editOverrides(persisted.editTicket(), combined(), "saved editor").applied());
    assert(!persisted.flush() && persisted.dirty());
    BinaryFile replacement; assert(replacement.loadFromMemory(std::vector<uint8_t>(512, 0x90), 0, "replacement"));
    assert(!persisted.replaceImage(std::move(replacement), {}, Engine::Zydis, Arch::X64, DocumentInstallPersistence::Ephemeral));
    assert(persisted.project().functionOverrides.size() == 1 && persisted.project().dataOverrides.size() == 1);
    failSave = false; assert(persisted.flush() && !persisted.dirty());
    assert(DeserializeProject(saved, roundtrip) && roundtrip.functionOverrides.size() == 1 && roundtrip.dataOverrides.size() == 1);

    // Unbounded function decisions support the final mapped byte. Explicit
    // half-open function/data extents keep the existing codec end restriction.
    DocumentContext lastByte(DocumentId{15104}, "last byte", factory);
    BinaryFile finalImage;
    assert(finalImage.loadFromMemory(std::vector<uint8_t>(64, 0x90), UINT64_MAX - 63, "final byte"));
    assert(lastByte.replaceImage(std::move(finalImage), {}, Engine::Zydis, Arch::X64,
        DocumentInstallPersistence::Ephemeral));
    assert(lastByte.editOverrides(lastByte.editTicket(), DefineDocumentFunction{ImageVA{UINT64_MAX}}, "last byte define").applied());
    assert(DeserializeProject(SerializeProject(lastByte.project()), roundtrip));
    assert(roundtrip.functionOverrides[0].address == UINT64_MAX);
    assert(lastByte.editOverrides(lastByte.editTicket(), UndefineDocumentFunction{ImageVA{UINT64_MAX}}, "last byte undefine").applied());
    assert(lastByte.replayProjectEdit(lastByte.editTicket(), false).applied());
    auto finalExtent = definition(UINT64_MAX); finalExtent.exactSize = 1;
    assert(!lastByte.editOverrides(lastByte.editTicket(), SetDocumentFunctionOverride{ImageVA{UINT64_MAX}, finalExtent}, "unrepresentable end").accepted());
    assert(!lastByte.editOverrides(lastByte.editTicket(), SetDocumentDataOverride{ImageVA{UINT64_MAX}, 1}, "unrepresentable end").accepted());
    finalExtent = {}; finalExtent.address = UINT64_MAX;
    assert(lastByte.editOverrides(lastByte.editTicket(), SetDocumentFunctionOverride{ImageVA{UINT64_MAX}, finalExtent}, "same final byte").status == DocumentEditStatus::Unchanged);

    // Reject a worst-case repeated table scan before planning any row edits.
    // A normal two-operation editor remains accepted at the table limit.
    DocumentContext workBound(DocumentId{15105}, "work bound", factory);
    ProjectState manyRows;
    for (size_t i = 0; i < 65536; ++i) {
        PjFunctionOverride row; row.address = i; manyRows.functionOverrides.push_back(std::move(row));
    }
    load(workBound, std::move(manyRows), 65536);
    BatchDocumentOverrides overload;
    overload.operations.reserve(65536);
    for (size_t i = 0; i < 65536; ++i) overload.operations.push_back(DefineDocumentFunction{ImageVA{i}});
    const auto workTicket = workBound.editTicket();
    const auto workEpoch = workBound.analysis().epoch();
    const auto* workRows = workBound.project().functionOverrides.data();
    const auto refused = workBound.editOverrides(workTicket, overload, "too much scan work");
    assert(!refused.accepted() && refused.error.find("work limit") != std::string::npos);
    assert(workBound.revision() == workTicket.revision && workBound.analysis().epoch() == workEpoch);
    assert(workBound.projectUndoCount() == 0 && workBound.projectRedoCount() == 0);
    assert(workBound.project().functionOverrides.data() == workRows && workBound.project().functionOverrides.size() == 65536);
    BatchDocumentOverrides ordinary;
    ordinary.operations.push_back(UndefineDocumentFunction{ImageVA{0}});
    ordinary.operations.push_back(SetDocumentDataOverride{ImageVA{8}, 1});
    assert(workBound.editOverrides(workTicket, ordinary, "ordinary editor at table limit").applied());

    // Every preparation allocation can fail without table/history/worker changes.
    std::puts("document_override_test: preparation fault sweep");
    load(document, old);
    const auto before = SerializeProject(document.project());
    const auto ticket = document.editTicket(); const auto epoch = document.analysis().epoch();
    size_t faults = 0;
    for (ptrdiff_t point = 0; point < 256; ++point) {
        DocumentOverrideCommand command = combined(); std::string label = "faulted combined editor";
        allocationFailure = point;
        auto attempt = document.prepareOverrideEdit(ticket, command, std::move(label));
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        assert(SerializeProject(document.project()) == before && document.revision() == ticket.revision);
        assert(document.analysis().epoch() == epoch && document.projectUndoCount() == 0);
        if (attempt.ready()) { assert(!consumed); break; }
        assert(consumed && !attempt.preview().error.empty()); ++faults;
    }
    assert(faults > 10 && faults < 256);
    std::printf("document_override_test: %zu preparation allocation faults passed\n", faults);
    auto atomic = document.prepareOverrideEdit(ticket, combined(), "allocation-free commit");
    assert(atomic.ready()); allocationFailure = 0;
    assert(document.commitOverrideEdit(std::move(atomic)).applied());
    assert(allocationFailure == 0); allocationFailure = -1;
    const auto appliedProject = SerializeProject(document.project());
    std::puts("document_override_test: replay fault sweep");
    const auto replayTicket = document.editTicket(); const auto undoCount = document.projectUndoCount();
    size_t replayFaults = 0;
    for (ptrdiff_t point = 0; point < 256; ++point) {
        allocationFailure = point;
        auto replay = document.replayProjectEdit(replayTicket, false);
        const bool consumed = allocationFailure == -1; allocationFailure = -1;
        if (replay.applied()) { assert(!consumed); break; }
        assert(consumed && !replay.error.empty()); ++replayFaults;
        assert(SerializeProject(document.project()) == appliedProject && document.revision() == replayTicket.revision);
        assert(document.projectUndoCount() == undoCount && document.projectRedoCount() == 0);
    }
    assert(replayFaults > 4 && replayFaults < 256);
    assert(SerializeProject(document.project()) == before);
    std::printf("document_override_test: %zu history allocation faults passed\n", replayFaults);
    // A huge but persistable replacement remains supported by a prepared barrier.
    ProjectState large;
    for (size_t i = 0; i < 2200; ++i) large.dataOverrides.push_back({i, 1, PjDataKind::Data, std::string(4096, 'x')});
    load(document, std::move(large), 4096);
    auto barrier = document.prepareOverrideEdit(document.editTicket(), SetDocumentDataOverride{ImageVA{0}, 2200}, "large replacement");
    assert(barrier.ready() && barrier.preview().historyBarrier);
    allocationFailure = 0; result = document.commitOverrideEdit(std::move(barrier));
    assert(allocationFailure == 0); allocationFailure = -1;
    assert(result.applied() && document.projectUndoCount() == 0 && document.project().dataOverrides.size() == 1);
    // The retained label also counts, even when the sparse row delta is tiny.
    auto labelBarrier = document.prepareOverrideEdit(document.editTicket(), DefineDocumentFunction{ImageVA{0}},
        std::string(kDocumentHistoryBytes, 'L'));
    assert(labelBarrier.ready() && labelBarrier.preview().historyBarrier);
    assert(document.commitOverrideEdit(std::move(labelBarrier)).applied() && document.projectUndoCount() == 0);
    std::puts("document_override_test: passed");
}
