#pragma once

#include "NotesEditor.h"
#include "Widgets.h"
#include "../App.h"
#include <climits>
#include <cstdio>

namespace ds::ui {

// A bounded std::string editor retains the entire prior value on rejection.
// Fixed char arrays would silently truncate restored records or pasted text.
inline NotesEditResult InputNotebookText(const char* label, std::string& text,
                                        size_t limit, float height = 0.0f) {
    struct Context { const std::string* previous; size_t limit; bool rejected = false; } context{&text, limit};
    const auto callback = [](ImGuiInputTextCallbackData* data) {
        auto& context = *static_cast<Context*>(data->UserData);
        if (data->EventFlag != ImGuiInputTextFlags_CallbackEdit ||
            static_cast<size_t>(data->BufTextLen) <= context.limit) return 0;
        const auto& previous = *context.previous;
        IM_ASSERT(previous.size() < static_cast<size_t>(data->BufSize));
        std::memcpy(data->Buf, previous.c_str(), previous.size() + 1);
        data->BufTextLen = static_cast<int>(previous.size());
        int cursor = std::clamp(data->CursorPos, 0, data->BufTextLen);
        while (cursor > 0 && cursor < data->BufTextLen &&
               (static_cast<unsigned char>(data->Buf[cursor]) & 0xC0) == 0x80) --cursor;
        data->CursorPos = data->SelectionStart = data->SelectionEnd = cursor;
        data->BufDirty = true;
        context.rejected = true;
        return 0;
    };
    const bool changed = height > 0
        ? ImGui::InputTextMultiline(label, &text, ImVec2(-1, height), ImGuiInputTextFlags_CallbackEdit, callback, &context)
        : ImGui::InputText(label, &text, ImGuiInputTextFlags_CallbackEdit, callback, &context);
    if (context.rejected)
        Toast(ToastKind::Warn, "Notebook field limit reached; the complete previous text was kept.");
    return {changed && !context.rejected, context.rejected};
}

struct NotebookUiActions {
    bool changed = false;
    bool navigate = false;
    bool bookmark = false;
    uint64_t address = 0;
};

inline NotebookUiActions RenderInvestigationNotebookDraft(std::vector<NotebookEntry>& entries, const ProjectState& project,
        const BinaryFile& binary, uint64_t selectedFileVA, bool canCapture) {
    NotebookUiActions actions;
    const bool durable = binary.loaded() && !binary.isMappedImage() && project.hash != 0;
    PanelHeader("Investigation notebook", "Questions, FILE evidence, hypotheses and analyst verification");
    ImGui::TextWrapped("Record what you think, then record how you checked it. A verdict is your assessment; saved bytes are evidence from the FILE image, not a record of live execution.");
    if (!durable) {
        ImGui::TextDisabled("Open a file-backed binary to save durable investigation records.");
        return actions;
    }
    const uint64_t nextId = NextNotebookEntryId(entries);
    ImGui::BeginDisabled(!nextId);
    const bool added = ImGui::Button("New question") && nextId != 0;
    if (added) {
        NotebookEntry entry;
        entry.id = nextId;
        entry.question = "What does this code do, and how can I verify it?";
        entries.push_back(std::move(entry));
        actions.changed = true;
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::TextDisabled("%zu / %zu records", entries.size(), kNotebookMaxEntries);
    if (!nextId) ImGui::TextDisabled("The notebook is full. Remove a record before adding another.");

    ImGui::BeginChild("investigation_records", ImVec2(0, 0));
    uint64_t removeEntry = 0;
    for (auto& entry : entries) {
        char identity[32];
        std::snprintf(identity, sizeof(identity), "%llX", static_cast<unsigned long long>(entry.id));
        ImGui::PushID(identity);
        if (added && entry.id == nextId) ImGui::SetNextItemOpen(true);
        const char* title = entry.question.empty() ? "Untitled question" : entry.question.c_str();
        const bool open = ImGui::TreeNodeEx("record", ImGuiTreeNodeFlags_SpanAvailWidth, "%s", title);
        if (open) {
            ImGui::TextUnformatted("Question");
            ImGui::SetNextItemWidth(-1);
            actions.changed |= InputNotebookText("##question", entry.question, kNotebookQuestionBytes).changed;
            ImGui::TextUnformatted("Hypothesis");
            actions.changed |= InputNotebookText("##hypothesis", entry.hypothesis, kNotebookTextBytes,
                                                ImGui::GetTextLineHeightWithSpacing() * 3).changed;
            ImGui::TextUnformatted("Verification method and result");
            actions.changed |= InputNotebookText("##verification", entry.verification, kNotebookTextBytes,
                                                ImGui::GetTextLineHeightWithSpacing() * 3).changed;
            int verdict = static_cast<int>(entry.verdict);
            if (ImGui::Combo("Analyst verdict", &verdict, "Unverified\0Supported\0Refuted\0Inconclusive\0")) {
                entry.verdict = static_cast<NotebookVerdict>(verdict);
                actions.changed = true;
            }
            const auto addEvidence = [&](uint64_t address, const std::string& label) {
                if (entry.evidence.size() >= kNotebookMaxEvidence) {
                    Toast(ToastKind::Warn, "This question already has 32 supporting addresses; none were dropped.");
                    return;
                }
                if (std::any_of(entry.evidence.begin(), entry.evidence.end(), [&](const auto& item) {
                        return item.address == address;
                    })) {
                    Toast(ToastKind::Info, "This FILE address is already recorded. Remove it explicitly before replacing its evidence.");
                    return;
                }
                size_t available = 0;
                const auto* bytes = binary.ptrFromVA(address, available);
                if (!bytes || !available) {
                    Toast(ToastKind::Warn, "This address is not backed by the active FILE image.");
                    return;
                }
                if (label.size() > kNotebookLabelBytes) {
                    Toast(ToastKind::Warn, "This bookmark label is too long for notebook evidence; shorten it first.");
                    return;
                }
                if (label.find('\0') != std::string::npos) {
                    Toast(ToastKind::Warn, "This bookmark label contains hidden NUL text; rename it before adding notebook evidence.");
                    return;
                }
                NotebookEvidence evidence;
                evidence.projectHash = project.hash;
                evidence.address = address;
                evidence.label = label;
                const size_t count = (std::min)(available, kNotebookEvidenceBytes);
                if (address > UINT64_MAX - (count - 1)) {
                    Toast(ToastKind::Warn, "This FILE evidence span overflows the address space.");
                    return;
                }
                evidence.bytes.assign(bytes, bytes + count);
                entry.evidence.push_back(std::move(evidence));
                actions.changed = true;
            };
            ImGui::BeginDisabled(!canCapture || entry.evidence.size() >= kNotebookMaxEvidence);
            if (ImGui::Button("Add selected FILE address") && canCapture)
                addEvidence(selectedFileVA, "Selected address");
            ImGui::EndDisabled();
            if (!canCapture && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Select an exact file-backed instruction. LIVE selections require a checked mapping to this FILE image.");
            SameLineIfFits(ImGui::CalcTextSize("Add bookmark...").x + ImGui::GetStyle().FramePadding.x * 2);
            if (ImGui::Button("Add bookmark...")) ImGui::OpenPopup("pick_bookmark");
            if (ImGui::BeginPopup("pick_bookmark")) {
                if (project.bookmarks.empty()) ImGui::TextDisabled("No saved bookmarks in this image.");
                ImGuiListClipper bookmarkRows;
                bookmarkRows.Begin(static_cast<int>((std::min)(project.bookmarks.size(), static_cast<size_t>(INT_MAX))));
                while (bookmarkRows.Step()) for (int row = bookmarkRows.DisplayStart; row < bookmarkRows.DisplayEnd; ++row) {
                    const size_t i = static_cast<size_t>(row);
                    const auto& bookmark = project.bookmarks[i];
                    ImGui::PushID(static_cast<int>(i));
                    char label[64];
                    std::snprintf(label, sizeof(label), "FILE 0x%llX", static_cast<unsigned long long>(bookmark.address));
                    if (ImGui::Selectable(label)) addEvidence(bookmark.address, bookmark.label);
                    std::string inlineLabel = bookmark.label;
                    std::replace(inlineLabel.begin(), inlineLabel.end(), '\n', ' ');
                    std::replace(inlineLabel.begin(), inlineLabel.end(), '\r', ' ');
                    ImGui::SameLine(); ImGui::TextUnformatted(inlineLabel.c_str());
                    if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", bookmark.label.c_str());
                    ImGui::PopID();
                }
                ImGui::EndPopup();
            }
            int removeEvidence = -1;
            for (size_t i = 0; i < entry.evidence.size(); ++i) {
                auto& evidence = entry.evidence[i];
                ImGui::PushID(static_cast<int>(i));
                size_t available = 0;
                const auto* current = binary.ptrFromVA(evidence.address, available);
                const bool owned = evidence.projectHash == project.hash && current && available;
                const bool matches = NotebookEvidenceMatches(evidence, project.hash, current, available);
                char address[48];
                std::snprintf(address, sizeof(address), "FILE 0x%llX", static_cast<unsigned long long>(evidence.address));
                ImGui::BeginDisabled(!owned);
                if (ImGui::SmallButton(address) && owned) { actions.navigate = true; actions.address = evidence.address; }
                SameLineIfFits(ImGui::CalcTextSize("Bookmark").x + ImGui::GetStyle().FramePadding.x * 2);
                if (ImGui::SmallButton("Bookmark") && owned) { actions.bookmark = true; actions.address = evidence.address; }
                ImGui::EndDisabled();
                SameLineIfFits(ImGui::CalcTextSize("Remove").x + ImGui::GetStyle().FramePadding.x * 2);
                if (ImGui::SmallButton("Remove")) removeEvidence = static_cast<int>(i);
                ImGui::TextWrapped("%s", matches ? "Saved FILE bytes match" : "FILE bytes changed or source unavailable; recheck verdict");
                ImGui::SetNextItemWidth(-1);
                actions.changed |= InputNotebookText("##label", evidence.label, kNotebookLabelBytes).changed;
                if (ImGui::IsItemHovered()) {
                    std::string bytes;
                    for (uint8_t value : evidence.bytes) {
                        char hex[4]; std::snprintf(hex, sizeof(hex), "%02X ", value); bytes += hex;
                    }
                    ImGui::SetTooltip("Saved FILE bytes: %s", bytes.c_str());
                }
                ImGui::PopID();
            }
            if (removeEvidence >= 0) {
                entry.evidence.erase(entry.evidence.begin() + removeEvidence);
                actions.changed = true;
            }
            if (entry.evidence.empty()) ImGui::TextDisabled("No supporting addresses yet. A hypothesis alone is not verification.");
            if (ImGui::SmallButton("Delete question...")) ImGui::OpenPopup("delete_record");
            if (ImGui::BeginPopup("delete_record")) {
                ImGui::TextUnformatted("Delete this question and its evidence?");
                if (ImGui::Button("Delete")) { removeEntry = entry.id; ImGui::CloseCurrentPopup(); }
                ImGui::SameLine();
                if (ImGui::Button("Keep")) ImGui::CloseCurrentPopup();
                ImGui::EndPopup();
            }
            ImGui::TreePop();
        }
        ImGui::PopID();
    }
    if (removeEntry) {
        std::erase_if(entries, [&](const auto& entry) { return entry.id == removeEntry; });
        actions.changed = true;
    }
    ImGui::EndChild();
    return actions;
}

struct NotebookUiState {
    DocumentEditTicket owner;
    uint64_t metadataGeneration = 0;
    std::vector<NotebookEntry> entries;
    std::string error;
    bool initialized = false, pending = false;
};

inline NotebookUiActions RenderInvestigationNotebook(AppContext& ctx,
        NotebookUiState& state, uint64_t selectedFileVA, bool canCapture) {
    const auto ticket = ctx.staticDocumentEditTicket();
    const auto generation = ctx.staticAnalystMetadataGeneration();
    const bool sameImage = state.initialized && state.owner.document == ticket.document &&
        state.owner.imageGeneration == ticket.imageGeneration;
    const auto refresh = [&] {
        state.entries = ctx.staticProject().investigations;
        state.owner = ctx.staticDocumentEditTicket();
        state.metadataGeneration = ctx.staticAnalystMetadataGeneration();
        state.initialized = true; state.pending = false; state.error.clear();
    };
    if (!sameImage || (!state.pending && state.metadataGeneration != generation)) refresh();
    if (!state.pending) state.owner = ticket;
    bool retry = false;
    if (state.pending) {
        ImGui::TextWrapped("Notebook draft not saved: %s", state.error.c_str());
        retry = ImGui::Button("Retry notebook edit");
        ImGui::SameLine();
        if (ImGui::Button("Discard notebook draft")) refresh();
    }
    ImGui::BeginDisabled(state.pending);
    auto actions = RenderInvestigationNotebookDraft(state.entries, ctx.staticProject(),
        ctx.staticBinary(), selectedFileVA, canCapture);
    ImGui::EndDisabled();
    const bool submit = actions.changed || (state.pending && retry);
    actions.changed = false;
    if (!submit) return actions;
    state.pending = true;
    const auto current = ctx.staticDocumentEditTicket();
    if (state.owner.document != current.document || state.owner.imageGeneration != current.imageGeneration ||
        state.owner.revision != current.revision || state.owner.imageRevision != current.imageRevision ||
        state.owner.historyGeneration != current.historyGeneration) {
        state.error = "The document changed. Your complete draft is retained; discard it to reload the saved notebook.";
        return actions;
    }
    try {
        const auto commit = [&](SetDocumentNotebookEntry command) {
            const auto result = ctx.editStaticAnalystMetadata(state.owner, command, "Edit investigation notebook");
            if (!result.accepted()) { state.error = result.error; return false; }
            actions.changed |= result.applied();
            state.owner = ctx.staticDocumentEditTicket();
            state.metadataGeneration = ctx.staticAnalystMetadataGeneration();
            return true;
        };
        // Compare only the bounded notebook domain, never copy ProjectState.
        // Each history entry retains the changed row and moves unchanged rows.
        for (size_t i = 0; i < ctx.staticProject().investigations.size();) {
            const auto id = ctx.staticProject().investigations[i].id;
            if (std::none_of(state.entries.begin(), state.entries.end(),
                    [&](const auto& row) { return row.id == id; })) {
                if (!commit({id, std::nullopt})) return actions;
            } else ++i;
        }
        for (const auto& row : state.entries) {
            const auto& saved = ctx.staticProject().investigations;
            const auto found = std::find_if(saved.begin(), saved.end(),
                [&](const auto& value) { return value.id == row.id; });
            if ((found == saved.end() || *found != row) && !commit({row.id, row})) return actions;
        }
        state.pending = false; state.error.clear();
    } catch (const std::exception&) {
        state.error = "There was not enough memory to prepare the edit. Your complete draft is retained.";
    }
    return actions;
}

} // namespace ds::ui
