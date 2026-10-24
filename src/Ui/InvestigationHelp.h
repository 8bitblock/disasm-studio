#pragma once
#include "../App.h"
#include "Theme.h"
#include "Widgets.h"
#include "imgui.h"

namespace ds::ui {
inline void RenderInvestigationGlossary(AppContext& ctx) {
    if (!ImGui::CollapsingHeader("Investigation terms and next steps", ImGuiTreeNodeFlags_DefaultOpen)) return;
    ImGui::TextWrapped("An observation is something captured from a file or a particular execution. An inference explains that evidence; a hypothesis still needs a check.");
    if (ctx.hasCursor) {
        if (!ctx.cursorLive && ctx.staticBinary().loaded()) {
            const auto& binary = ctx.staticBinary();
            ImGui::Text("Selected FILE VA: 0x%llX", static_cast<unsigned long long>(ctx.cursorVA));
            if (ctx.cursorVA >= binary.imageBase())
                ImGui::Text("RVA / image-base offset: 0x%llX", static_cast<unsigned long long>(ctx.cursorVA - binary.imageBase()));
            uint64_t offset = 0;
            if (binary.vaToOffset(ctx.cursorVA, offset))
                ImGui::Text("File offset: 0x%llX", static_cast<unsigned long long>(offset));
            else ImGui::TextDisabled("The selected address has no file backing.");
        } else if (ctx.cursorLive) {
            ImGui::TextWrapped("The selected address belongs to a LIVE session. A runtime VA can differ from its FILE VA after relocation; do not subtract an unrelated file's base.");
        }
        if (!ctx.cursorFuncName.empty()) ImGui::TextWrapped("Selected function label: %s (a name alone does not prove behavior).", ctx.cursorFuncName.c_str());
    } else ImGui::TextDisabled("Select an instruction to see its address example here.");
    const std::pair<const char*, const char*> terms[] = {
        {"VA / RVA / file offset", "A VA identifies a mapped address. An RVA is relative to an image base. A file offset identifies a byte in the file; sections and relocations mean these values need not match."},
        {"Cross-reference (xref)", "A decoded use of an address, such as a call or data reference. Select a string and Find references to find candidate uses. A partial search cannot prove no uses exist."},
        {"Basic block", "A sequence with one entry and a control-flow exit. Graph shows possible successor blocks. A possible edge does not show which path ran."},
        {"Stack frame", "A function's use of stack storage for return state, saved registers and local values. Optimized code can omit a frame pointer; stack-looking values are not automatically caller frames."},
        {"Calling convention", "Rules for passing arguments, returning values and preserving registers. Inspect call sites and callee effects; inferred argument names or types are not a recovered source declaration."},
        {"Flags / conditional branch", "Flags record arithmetic results such as zero or carry. A branch tests particular flags; intervening instructions may replace them. Select the branch to inspect its condition and destinations."},
        {"Static / live / recorded", "FILE analysis describes bytes and possible behavior. LIVE values belong to the current checked process session. Recorded values describe a past stop; browsing them does not rewind the process."},
        {"Hypothesis / verification", "Write the question in Notes > Investigations, link the supporting FILE addresses and state a predicted result. Record what you checked and whether it supported or contradicted the hypothesis."}
    };
    for (const auto& term : terms) {
        if (ImGui::TreeNode(term.first)) { ImGui::TextWrapped("%s", term.second); ImGui::TreePop(); }
    }
    ImGui::SeparatorText("When an action is unavailable");
    ImGui::TextWrapped("Registers or stepping: attach to the intended process, pause execution and select its thread. Value origins: select an analyzed FILE x86/x64 instruction. Pseudocode: select an owned function on a supported architecture. References: wait for the index or review its partial-coverage reason.");
    if (ImGui::SmallButton("Open process selection")) ctx.requestedTab = "Communications";
}
} // namespace ds::ui
