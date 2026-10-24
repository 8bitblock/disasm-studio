#include "Core/Project.h"
#include "Core/Json.h"
#include "Core/PracticeInvestigations.h"
#include "Core/BinaryFile.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>

using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)

int main() {
    ProjectState project;
    project.hash = 0xFEDCBA9876543210ull;
    project.notes = "Legacy notes stay separate, including \"quotes\" and \nnewlines.";
    NotebookEntry entry;
    entry.id = 0xF0123456789ABCDEull;
    entry.question = "Where is the decision made?";
    entry.hypothesis = "The returned value selects the message.";
    entry.verification = "Compared both destinations; execution is still unobserved.";
    entry.verdict = NotebookVerdict::Inconclusive;
    entry.evidence.push_back({project.hash, 0, "Valid VA zero", {0x31, 0xC0, 0xC3}});
    entry.evidence.push_back({project.hash, 0xFEDCBA9876543210ull, "High address", {0x90}});
    project.investigations.push_back(entry);
    CHECK(ValidateInvestigationNotebook(project.investigations, project.hash));
    CHECK(project.hasContent());
    CHECK(NextNotebookEntryId(project.investigations) == entry.id + 1);
    const auto serialized = SerializeProject(project);
    ProjectState loaded;
    CHECK(DeserializeProject(serialized, loaded));
    CHECK(loaded.notes == project.notes && loaded.investigations.size() == 1);
    CHECK(SerializeProject(loaded) == serialized);
    CHECK(loaded.investigations[0].evidence[0].address == 0);
    CHECK(loaded.investigations[0].evidence[1].address == 0xFEDCBA9876543210ull);
    for (int version = 1; version <= 5; ++version) {
        CHECK(DeserializeProject("{\"version\":" + std::to_string(version) + ",\"notes\":\"kept\"}", loaded));
        CHECK(loaded.notes == "kept" && loaded.investigations.empty());
    }

    json::Value root;
    CHECK(json::Parse(serialized, root));
    CHECK(root.find("version") && root.find("version")->num == 7);
    // The two independent local v6 writers introduced additive domains. Read
    // either legacy form, and preserve both in the combined v7 writer.
    auto notebookV6 = root;
    notebookV6.set("version", json::Value::Int(6));
    CHECK(DeserializeProject(json::Dump(notebookV6), loaded));
    CHECK(loaded.investigations == project.investigations && loaded.valueAnnotations.empty());
    ValueAnnotation alias;
    alias.anchor.functionVA = 0;
    alias.anchor.definitionVA = 0;
    alias.anchor.definitionValid = true;
    alias.anchor.storage = "rax";
    alias.anchor.widthBits = 64;
    alias.anchor.fingerprint = 123;
    alias.name = "decision";
    auto combined = project;
    combined.valueAnnotations.push_back(alias);
    json::Value both;
    CHECK(json::Parse(SerializeProject(combined), both));
    both.set("version", json::Value::Int(6));
    CHECK(DeserializeProject(json::Dump(both), loaded));
    CHECK(loaded.investigations == project.investigations && loaded.valueAnnotations == combined.valueAnnotations);
    combined.investigations.clear();
    CHECK(json::Parse(SerializeProject(combined), both));
    both.set("version", json::Value::Int(6));
    CHECK(DeserializeProject(json::Dump(both), loaded));
    CHECK(loaded.investigations.empty() && loaded.valueAnnotations == combined.valueAnnotations);
    const auto reject = [&](json::Value invalid) {
        ProjectState kept;
        kept.name = "unchanged";
        CHECK(!DeserializeProject(json::Dump(invalid), kept));
        CHECK(kept.name == "unchanged" && kept.investigations.empty());
    };
    for (int version = 1; version <= 5; ++version) {
        auto preNotebook = root;
        preNotebook.set("version", json::Value::Int(version));
        reject(preNotebook);
    }
    auto invalid = root;
    invalid.find("investigations")->arr[0].set("id", json::Value::Str("0x0")); reject(invalid);
    invalid = root;
    invalid.find("investigations")->arr.push_back(invalid.find("investigations")->arr[0]); reject(invalid);
    invalid = root;
    invalid.find("investigations")->arr[0].set("verdict", json::Value::Int(256)); reject(invalid);
    invalid = root;
    invalid.find("investigations")->arr[0].set("question", json::Value::Str(std::string(kNotebookQuestionBytes + 1, 'x'))); reject(invalid);
    invalid = root;
    invalid.find("investigations")->arr[0].find("evidence")->arr[0].set("hash", json::Value::Str("0x1")); reject(invalid);
    invalid = root;
    invalid.find("investigations")->arr[0].find("evidence")->arr[0].set("address", json::Value::Str("0xFFFFFFFFFFFFFFFF")); reject(invalid);
    invalid = root;
    invalid.find("investigations")->arr[0].find("evidence")->arr[0].set("bytes", json::Value::Str("90 zz")); reject(invalid);
    invalid = root;
    invalid.find("investigations")->arr[0].find("evidence")->arr[0].set("bytes", json::Value::Str("")); reject(invalid);
    invalid = root;
    auto& evidence = invalid.find("investigations")->arr[0].find("evidence")->arr;
    evidence.push_back(evidence[0]); reject(invalid);

    // Embedded NUL is legal JSON, but would hide a suffix from ImGui's editor.
    // Reject every notebook text field instead of letting an edit truncate it.
    const std::string embeddedNul("visible\0hidden", 14);
    for (const char* field : {"question", "hypothesis", "verification"}) {
        invalid = root;
        invalid.find("investigations")->arr[0].set(field, json::Value::Str(embeddedNul));
        reject(invalid);
    }
    invalid = root;
    invalid.find("investigations")->arr[0].find("evidence")->arr[0].set("label", json::Value::Str(embeddedNul));
    reject(invalid);
    // This stricter notebook rule does not alter legacy free-note persistence.
    auto legacyNotes = project;
    legacyNotes.notes = embeddedNul;
    CHECK(DeserializeProject(SerializeProject(legacyNotes), loaded));
    CHECK(loaded.notes == embeddedNul);

    auto boundary = project;
    boundary.investigations[0].question.assign(kNotebookQuestionBytes, '\n');
    boundary.investigations[0].hypothesis.assign(kNotebookTextBytes, 'h');
    boundary.investigations[0].verification.assign(kNotebookTextBytes, '\t');
    CHECK(DeserializeProject(SerializeProject(boundary), loaded));
    CHECK(loaded.investigations[0].question == boundary.investigations[0].question);
    boundary.investigations[0].verification.push_back('!');
    bool rejectedWriter = false;
    try { (void)SerializeProject(boundary); } catch (const std::invalid_argument&) { rejectedWriter = true; }
    CHECK(rejectedWriter);
    const uint8_t matching[] = {0x31, 0xC0, 0xC3};
    const uint8_t changed[] = {0x31, 0xC0, 0x90};
    CHECK(NotebookEvidenceMatches(entry.evidence[0], project.hash, matching, 3));
    CHECK(!NotebookEvidenceMatches(entry.evidence[0], project.hash + 1, matching, 3));
    CHECK(!NotebookEvidenceMatches(entry.evidence[0], project.hash, matching, 2));
    CHECK(!NotebookEvidenceMatches(entry.evidence[0], project.hash, changed, 3));
    boundary = project;
    boundary.investigations[0].id = UINT64_MAX;
    CHECK(NextNotebookEntryId(boundary.investigations) == 0);

    const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    const auto directory = std::filesystem::temp_directory_path() / ("disasm-notebook-" + suffix);
    const char* previous = std::getenv("DS_PROJECTS_DIR");
    const std::string oldDirectory = previous ? previous : "";
#ifdef _WIN32
    _putenv_s("DS_PROJECTS_DIR", directory.string().c_str());
#else
    setenv("DS_PROJECTS_DIR", directory.string().c_str(), 1);
#endif
    // Real atomic store and malformed-save rollback, not just JSON equivalence.
    CHECK(SaveProjectDetailed(project).saved);
    CHECK(LoadProject(project.hash, loaded));
    CHECK(loaded.notes == project.notes && loaded.investigations[0].question == entry.question);
    boundary = project;
    boundary.investigations[0].evidence[0].projectHash++;
    CHECK(!SaveProjectDetailed(boundary).saved);
    CHECK(LoadProject(project.hash, loaded));
    CHECK(loaded.investigations[0].evidence[0].projectHash == project.hash);

    std::string durableNotebook;
    CHECK(atomic_file::Read(ProjectPathForHash(project.hash), durableNotebook));
    for (int field = 0; field < 4; ++field) {
        auto malformed = project;
        auto& record = malformed.investigations[0];
        std::string* text[] = {&record.question, &record.hypothesis, &record.verification, &record.evidence[0].label};
        *text[field] = embeddedNul;
        CHECK(!ValidateInvestigationNotebook(malformed.investigations, malformed.hash));
        bool rejectedText = false;
        try { (void)SerializeProject(malformed); }
        catch (const std::invalid_argument&) { rejectedText = true; }
        CHECK(rejectedText);
        CHECK(!SaveProjectDetailed(malformed).saved);
        CHECK(*text[field] == embeddedNul); // reject, never mutate/truncate the draft
        std::string afterRejectedSave;
        CHECK(atomic_file::Read(ProjectPathForHash(project.hash), afterRejectedSave));
        CHECK(afterRejectedSave == durableNotebook); // exact prior durable bytes survive
        CHECK(LoadProject(project.hash, loaded));
        CHECK(loaded.investigations[0].question == entry.question &&
              loaded.investigations[0].hypothesis == entry.hypothesis &&
              loaded.investigations[0].verification == entry.verification &&
              loaded.investigations[0].evidence[0].label == entry.evidence[0].label);
    }

    std::string firstPath;
    for (bool optimized : {false, true}) {
        std::string path, error;
        CHECK(practice::Materialize(optimized, path, error));
        CHECK(!path.empty());
        BinaryFile binary;
        CHECK(binary.load(path));
        CHECK(binary.machine() == MachineArch::X64 && binary.format() == BinFormat::PE32Plus);
        CHECK(binary.exports().size() == 3);
        CHECK(std::any_of(binary.exports().begin(), binary.exports().end(), [](const auto& symbol) { return symbol.name == "sum_to"; }));
        if (optimized) CHECK(path != firstPath); else firstPath = path;
        // Reopening preserves bytes and notebook hash; changed targets are not overwritten.
        CHECK(practice::Materialize(optimized, path, error));
    }
    { std::ofstream changedFile(firstPath, std::ios::binary | std::ios::trunc); changedFile << "analyst-edited"; }
    std::string refused, error;
    CHECK(!practice::Materialize(false, refused, error) && !error.empty());
    CHECK(practice::lessons.size() == 5);
    for (const auto& lesson : practice::lessons)
        for (const auto* hint : lesson.hints) CHECK(hint && *hint);
#ifdef _WIN32
    _putenv_s("DS_PROJECTS_DIR", oldDirectory.c_str());
#else
    if (previous) setenv("DS_PROJECTS_DIR", oldDirectory.c_str(), 1); else unsetenv("DS_PROJECTS_DIR");
#endif
    std::printf("investigation_notebook_test: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
