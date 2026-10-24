#include "Core/DocumentContext.h"
#include "Core/ListingPage.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <new>

#undef assert
#define assert(value) do { if (!(value)) { std::fprintf(stderr, "FAILED line %d: %s\n", __LINE__, #value); std::abort(); } } while (false)

thread_local ptrdiff_t failAllocation = -1;
void* operator new(size_t size) {
    if (failAllocation == 0) { failAllocation = -1; throw std::bad_alloc{}; }
    if (failAllocation > 0) --failAllocation;
    if (void* value = std::malloc(size ? size : 1)) return value;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }

using namespace ds;
class Decoder final : public IDisassembler {
public:
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "view-checkpoint-test"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t, Instruction&) override { return false; }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};

int main(int argc, char** argv) {
    assert(argc && argv && argv[0]);
    std::filesystem::current_path(std::filesystem::absolute(argv[0]).parent_path());
    { std::ofstream out("view.bin", std::ios::binary); std::string bytes(4096, '\x90'); out.write(bytes.data(), bytes.size()); }
    DocumentContext document(DocumentId{11991}, "view", [](const DecoderConfig&) { return std::make_unique<Decoder>(); });
    BinaryFile image; assert(image.loadRaw("view.bin", 0));
    ProjectState initial; initial.hash = image.contentHash();
    initial.listingLayoutSaved = true; initial.peHeaderVisible = false; initial.peHeaderFolded = true;
    initial.listingSections = {{0, std::string(70, 'A'), true, false}};
    initial.lastCursor = 128; initial.lastCursorValid = true;
    document.setSaveCallback([](const auto&, const auto&, std::string&) { return true; });
    assert(document.replaceImage(std::move(image), std::move(initial), Engine::Zydis, Arch::X64, DocumentInstallPersistence::DurableSnapshot));
    assert(document.editAnnotations(document.editTicket(), SetDocumentName{ImageVA{0}, "name"}, "name").applied());
    assert(document.replayProjectEdit(document.editTicket(), false).applied());
    const auto before = SerializeProject(document.project());
    const auto ticket = document.editTicket();
    const auto undo = document.projectUndoCount(), redo = document.projectRedoCount();
    ListingLayout layout;
    layout.peHeaderVisible = true; layout.peHeaderFolded = false;
    layout.sections = {{0, std::string(70, 'A'), false, true}, {24, std::string(100, 'B'), true, false}};
    assert(document.markViewCheckpointPending(ticket));
    size_t failures = 0;
    for (ptrdiff_t at = 0; at < 64; ++at) {
        failAllocation = at;
        const auto result = document.checkpointView(ticket, ImageVA{0}, true, &layout);
        const bool consumed = failAllocation == -1; failAllocation = -1;
        if (result.accepted) { assert(!consumed && result.layoutChanged); break; }
        assert(consumed && result.error && document.viewCheckpointPending());
        assert(document.revision() == ticket.revision && SerializeProject(document.project()) == before);
        assert(document.projectUndoCount() == undo && document.projectRedoCount() == redo);
        ++failures;
    }
    assert(failures >= 4 && failures < 64);
    assert(!document.viewCheckpointPending() && document.revision() == ticket.revision + 1);
    assert(document.project().lastCursorValid && document.project().lastCursor == 0);
    assert(document.project().listingSections[0].folded && !document.project().listingSections[0].visible);
    assert(document.projectUndoCount() == undo && document.projectRedoCount() == redo);
    const auto changed = document.editTicket();
    assert(document.markViewCheckpointPending(changed));
    failAllocation = 0;
    auto result = document.checkpointView(changed, ImageVA{0}, true, &layout);
    assert(failAllocation == 0); failAllocation = -1;
    assert(result.accepted && !result.layoutChanged && !document.viewCheckpointPending());
    assert(document.revision() == changed.revision);
    assert(document.flush() && !document.dirty());
    // Navigation alone rides on explicit saves, never autosaves or analyst undo.
    const auto savedRevision = document.revision();
    failAllocation = 0;
    result = document.checkpointView(document.editTicket(), ImageVA{64}, true);
    assert(failAllocation == 0); failAllocation = -1;
    assert(result.accepted && document.revision() == savedRevision && !document.dirty());
    assert(document.flush() && document.revision() == savedRevision + 1);
    // Pending view drafts and cursor-only navigation do not change the edit
    // ticket. A prepared durable Types save must observe both at commit time.
    auto preparedTypes = document.prepareTypesEdit(document.editTicket(), AddDocumentScalarTypes{}, "presets", true);
    assert(preparedTypes.ready());
    size_t storeCalls = 0;
    document.setSaveCallback([&](const auto&, const auto&, std::string&) { ++storeCalls; return true; });
    const auto beforeTypes = SerializeProject(document.project());
    const auto typesTicket = document.editTicket();
    assert(document.markViewCheckpointPending(typesTicket));
    failAllocation = 0;
    const auto refusedTypes = document.commitTypesEdit(std::move(preparedTypes));
    assert(failAllocation == 0); failAllocation = -1;
    assert(!refusedTypes.accepted() && !refusedTypes.error.empty() && storeCalls == 0);
    assert(document.revision() == typesTicket.revision && SerializeProject(document.project()) == beforeTypes);
    assert(document.projectUndoCount() == undo && document.projectRedoCount() == redo);
    assert(document.checkpointView(document.editTicket(), ImageVA{64}, true, &layout).accepted);
    preparedTypes = document.prepareTypesEdit(document.editTicket(), AddDocumentScalarTypes{}, "presets", true);
    assert(preparedTypes.ready());
    assert(document.checkpointView(document.editTicket(), ImageVA{0}, true).accepted);
    bool currentCursorSaved = false;
    document.setSaveCallback([&](const auto&, const auto& snapshot, std::string&) {
        ++storeCalls; currentCursorSaved = snapshot.lastCursorValid && snapshot.lastCursor == 0;
        return true;
    });
    failAllocation = 0;
    const auto acceptedTypes = document.commitTypesEdit(std::move(preparedTypes));
    assert(failAllocation == 0); failAllocation = -1;
    assert(acceptedTypes.accepted() && storeCalls == 1 && currentCursorSaved);
    assert(document.project().lastCursorValid && document.project().lastCursor == 0 && !document.dirty());
    assert(!document.markViewCheckpointPending(ticket));
    assert(!document.checkpointView(ticket, ImageVA{88}, true, &layout).accepted);
    auto wrong = document.editTicket(); wrong.document.value++;
    assert(!document.checkpointView(wrong, ImageVA{88}, true, &layout).accepted);
    const auto bytesTicket = document.editTicket(); const uint8_t ret = 0xc3;
    assert(document.writeImage(0, &ret, 1) == 1);
    assert(!document.checkpointView(bytesTicket, ImageVA{88}, true, &layout).accepted);
    // Invalid saved shapes refuse atomically and pending view ownership survives.
    assert(document.markViewCheckpointPending(document.editTicket()));
    auto invalid = layout; invalid.sections.push_back(invalid.sections[0]);
    const auto oldLayout = SerializeProject(document.project());
    assert(!document.checkpointView(document.editTicket(), ImageVA{99}, true, &invalid).accepted);
    invalid = layout; invalid.sections[0].name.assign(257, 'x');
    assert(!document.checkpointView(document.editTicket(), ImageVA{99}, true, &invalid).accepted);
    invalid = layout; invalid.sections.resize(4097);
    assert(!document.checkpointView(document.editTicket(), ImageVA{99}, true, &invalid).accepted);
    assert(SerializeProject(document.project()) == oldLayout && document.viewCheckpointPending());
    // A cursor-only update cannot clear a pending listing draft. Both direct
    // Core transitions and the durable Types writer must retain the owner.
    assert(document.checkpointView(document.editTicket(), ImageVA{64}, true).accepted);
    std::string error;
    assert(!document.flush(&error) && !error.empty());
    assert(!document.clearImage(&error) && !document.close(&error) && document.open());
    BinaryFile other; assert(other.loadRaw("view.bin", 0));
    ProjectState otherProject; otherProject.hash = other.contentHash();
    assert(!document.replaceImage(std::move(other), std::move(otherProject), Engine::Zydis, Arch::X64, DocumentInstallPersistence::DurableSnapshot));
    assert(!document.editTypes(document.editTicket(), AddDocumentScalarTypes{}, "presets", true).accepted());
    assert(document.checkpointView(document.editTicket(), ImageVA{64}, true, &layout).accepted);
    document.setSaveCallback([](const auto&, const auto&, std::string& error) { error = "store refused"; return false; });
    layout.sections[0].folded = false;
    assert(document.checkpointView(document.editTicket(), ImageVA{64}, true, &layout).layoutChanged);
    assert(!document.close(&error) && error == "store refused" && document.dirty());
    ProjectState roundtrip;
    assert(DeserializeProject(SerializeProject(document.project()), roundtrip));
    assert(!roundtrip.listingSections[0].folded && roundtrip.lastCursor == 64 && roundtrip.lastCursorValid);
    document.setSaveCallback([](const auto&, const auto&, std::string&) { return true; });
    assert(document.close());
    std::printf("View checkpoint: %zu preparation allocation refusals; ownership, history, schema and close barriers passed\n", failures);
}
