#pragma once
#include "../Core/Debugger.h"
#include <imgui.h>

namespace ds::ui {
// A receipt is retained across rejection/retry and across display changes.
// Submission never flips the displayed native policy or closes an edit draft.
struct DebuggerCommandReceipt {
    DebugCommandId id=0;
    DebugCommandError rejected=DebugCommandError::None;
    bool accept(DebugAdmission admission) noexcept {
        rejected=admission.error;if(admission)id=admission.id;return bool(admission);
    }
    bool pending(Debugger& debug) const {
        if(!id)return false;const auto receipt=debug.observe(id);
        return !receipt.terminal() && receipt.phase!=DebugCommandPhase::Expired;
    }
    void render(Debugger& debug,const char* label) {
        if(rejected!=DebugCommandError::None)ImGui::TextWrapped("%s request refused: %s",label,DebugCommandErrorText(rejected));
        if(!id)return;
        const auto receipt=debug.observe(id);
        ImGui::PushID(this);
        if(receipt.phase==DebugCommandPhase::Queued)ImGui::TextDisabled("%s queued; no native effect yet",label);
        else if(receipt.phase==DebugCommandPhase::Recovering)ImGui::TextWrapped("%s repair pending on the original target",label);
        else if(receipt.phase==DebugCommandPhase::Expired)ImGui::TextDisabled("%s receipt expired",label);
        else if(!receipt.terminal())ImGui::TextDisabled("%s is being verified",label);
        else if(receipt.outcome==DebugCommandOutcome::Succeeded) {
            if(receipt.observerResult && receipt.observerResult->effect==DebugObserverEffect::PolicyApplied)
                ImGui::TextDisabled("%s policy applied: %zu installed, %zu not installed at dispatch",label,receipt.observerResult->installed,receipt.observerResult->skipped);
            else ImGui::TextDisabled("%s verified",label);
        }else ImGui::TextWrapped("%s: %s%s%s",label,
            receipt.outcome==DebugCommandOutcome::Cancelled?"cancelled":receipt.outcome==DebugCommandOutcome::Retired?"retired":"failed",
            receipt.error==DebugCommandError::None?"":": ",receipt.error==DebugCommandError::None?"":DebugCommandErrorText(receipt.error));
        if(!receipt.terminal() && receipt.phase!=DebugCommandPhase::Expired && ImGui::SmallButton("Cancel pending request"))(void)debug.cancel(id);
        ImGui::PopID();
    }
};
} // namespace ds::ui
