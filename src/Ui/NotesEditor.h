#pragma once

#include "imgui.h"
#include "imgui_internal.h"
#include "imgui_stdlib.h"
#include "../Core/Project.h"
#include <algorithm>
#include <cstring>
#include <new>
#include <optional>
#include <string>

namespace ds::ui {

struct NotesEditResult { bool changed = false; bool rejected = false; };
struct NotesEditAcceptor {
    void* context = nullptr;
    bool (*accept)(void*, std::string_view) = nullptr;
};

// CallbackEdit runs on ImGui's internal buffer before copying into the supplied
// string. Prepare a separate mirror before the acceptor publishes a document
// edit, and leave the original caller buffer alive until ImGui returns. The prior value stays available
// without taking a full-text snapshot on every frame. Rejected edits restore
// that complete prior value, including text after a middle insertion.
inline NotesEditResult InputProjectNotes(const char* label, std::string& notes,
                                        ImVec2 size, bool reload = false, NotesEditAcceptor accept = {}) {
    if (reload)
        if (auto* state = ImGui::GetInputTextState(ImGui::GetID(label)))
            state->ReloadUserBufAndKeepSelection();
    struct EditContext {
        std::string* previous;
        NotesEditAcceptor accept;
        std::optional<std::string> prepared;
        bool rejected = false;
    } context{&notes, accept, {}};
    const bool changed = ImGui::InputTextMultiline(label, notes.data(), notes.capacity() + 1, size,
        ImGuiInputTextFlags_CallbackEdit | ImGuiInputTextFlags_CallbackResize, [](ImGuiInputTextCallbackData* data) {
            auto& edit = *static_cast<EditContext*>(data->UserData);
            if (data->EventFlag == ImGuiInputTextFlags_CallbackResize) {
                // Do not invalidate the original notes.data() passed into ImGui,
                // even when a rejected paste required a much larger candidate.
                auto& destination = edit.prepared ? *edit.prepared : *edit.previous;
                IM_ASSERT(static_cast<size_t>(data->BufTextLen) == destination.size());
                data->Buf = destination.data();
                return 0;
            }
            if (data->EventFlag != ImGuiInputTextFlags_CallbackEdit) return 0;
            const std::string_view candidate(data->Buf, data->BufTextLen);
            if (ProjectNotesFitPersistenceBudget(candidate)) {
                try {
                    std::string prepared(candidate);
                    if (!edit.accept.accept || edit.accept.accept(edit.accept.context, candidate)) {
                        edit.prepared.emplace(std::move(prepared));
                        return 0;
                    }
                } catch (const std::bad_alloc&) { /* restore the complete prior value below */ }
            }
            const auto& previous = *edit.previous;
            // Existing project notes are bounded by the project JSON reader.
            // Editing keeps ImGui's previous buffer capacity, including deletes.
            IM_ASSERT(previous.size() < static_cast<size_t>(data->BufSize));
            std::memcpy(data->Buf, previous.c_str(), previous.size() + 1);
            data->BufTextLen = static_cast<int>(previous.size());
            int cursor = std::clamp(data->CursorPos, 0, data->BufTextLen);
            while (cursor > 0 && cursor < data->BufTextLen &&
                   (static_cast<unsigned char>(data->Buf[cursor]) & 0xC0) == 0x80) --cursor;
            data->CursorPos = data->SelectionStart = data->SelectionEnd = cursor;
            data->BufDirty = true;
            edit.rejected = true;
            return 0;
        }, &context);
    if (context.prepared) notes.swap(*context.prepared);
    return {changed && !context.rejected, context.rejected};
}

} // namespace ds::ui
