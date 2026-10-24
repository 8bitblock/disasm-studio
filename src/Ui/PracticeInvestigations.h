#pragma once

#include "../App.h"
#include "../Core/PracticeInvestigations.h"
#include "Widgets.h"
#include "imgui.h"

namespace ds::ui {

// Usable from the empty workspace, Overview and Notes. All targets open through
// the normal staged document transaction; nothing is launched by these buttons.
inline void RenderPracticeInvestigations(AppContext& ctx) {
    ImGui::PushID("practice_investigations");
    ImGui::TextWrapped("Investigate a small program that computes a total, chooses a message, prints it and exits. Both bundled x64 PE builds use the source below. Open a sample, then use the ordinary Strings, Functions, Assembly, Graph, Pseudocode, debugger and Notes controls.");
    const auto openSample = [&](bool optimized) {
        std::string path, error;
        if (!practice::Materialize(optimized, path, error)) {
            Toast(ToastKind::Error, error.c_str());
            return;
        }
        if (!ctx.beginBinaryLoadPath(path)) Toast(ToastKind::Error, "Could not queue the practice image. Check the document-operation status.");
    };
    if (ImGui::Button("Open unoptimized sample (/Od)")) openSample(false);
    SameLineIfFits(ImGui::CalcTextSize("Open optimized sample (/O2)").x + ImGui::GetStyle().FramePadding.x * 2);
    if (ImGui::Button("Open optimized sample (/O2)")) openSample(true);
    ImGui::TextDisabled("Opening analyzes a FILE image. Run is a separate, explicit action.");
    if (ImGui::Button("Prepare both files and copy paths")) {
        std::string unoptimized, optimized, error;
        if (practice::Materialize(false, unoptimized, error) && practice::Materialize(true, optimized, error)) {
            ImGui::SetClipboardText((unoptimized + "\n" + optimized).c_str());
            Toast(ToastKind::Success, "Both sample paths copied. Use them as the two inputs in Binary Diff.");
        } else Toast(ToastKind::Error, error.c_str());
    }
    for (size_t i = 0; i < practice::lessons.size(); ++i) {
        const auto& lesson = practice::lessons[i];
        ImGui::PushID(static_cast<int>(i));
        if (ImGui::TreeNode(lesson.title)) {
            ImGui::TextWrapped("%s", lesson.question);
            const ImGuiID hintId = ImGui::GetID("revealed_hints");
            auto* storage = ImGui::GetStateStorage();
            int revealed = std::clamp(storage->GetInt(hintId, 0), 0, 3);
            for (int hint = 0; hint < revealed; ++hint) {
                ImGui::TextDisabled("Hint %d", hint + 1);
                ImGui::TextWrapped("%s", lesson.hints[static_cast<size_t>(hint)]);
            }
            if (revealed < 3 && ImGui::SmallButton(revealed ? "Reveal next hint" : "Reveal first hint"))
                storage->SetInt(hintId, revealed + 1);
            if (revealed) {
                if (revealed < 3) ImGui::SameLine();
                if (ImGui::SmallButton("Hide hints")) storage->SetInt(hintId, 0);
            }
            ImGui::TreePop();
        }
        ImGui::PopID();
    }
    if (ImGui::TreeNode("Source and rebuild instructions")) {
        ImGui::TextWrapped("tools/practice/investigation.c is the source for both bundled builds. tools/practice/build.ps1 rebuilds native x64 /Od and /O2 versions using Visual Studio C++ tools. Exported names make the three teaching functions discoverable without symbol downloads.");
        if (ImGui::SmallButton("Copy complete source")) ImGui::SetClipboardText(practice::source);
        ImGui::BeginChild("practice_source", ImVec2(0, ImGui::GetTextLineHeightWithSpacing() * 16),
                          ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
        ImGui::TextUnformatted(practice::source);
        ImGui::EndChild();
        ImGui::TreePop();
    }
    ImGui::PopID();
}

} // namespace ds::ui
