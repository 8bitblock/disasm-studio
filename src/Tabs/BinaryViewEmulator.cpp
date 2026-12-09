#include "BinaryViewTab.h"
#include "../App.h"
#include "../Core/SnippetEmulator.h"
#include "../Core/StartupRequirements.h"
#include "../Ui/Fonts.h"
#include "../Ui/Icons.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "imgui.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace ds {

void BinaryViewTab::renderEmulatorWorkspace(AppContext& ctx, bool compactDrawer) {
    const BinaryFile& bin = ctx.staticBinary();
    IDisassembler* dis = ctx.staticDisassembler();
    if (!bin.loaded() || !dis) {
        ui::EmptyState(DS_ICON_PLAY, "Open an x86/x64 binary to run the Snippet Emulator",
                       "Deterministic copy-on-write sandboxed execution runs directly against your FILE bytes and active patches.");
        return;
    }
    if (ctx.staticArch() != Arch::X86 && ctx.staticArch() != Arch::X64) {
        ImGui::TextColored(theme::col::warn(), "Snippet Emulator supports x86 and x64 images (active: %s).",
                           ArchName(ctx.staticArch()));
        return;
    }

    const float scale = theme::UiScale();
    const bool fileCursorValid = cursorLive_ ? staticCursorValid_ : cursorValid_;
    const uint64_t fileCursorVA = cursorLive_ ? staticCursorVA_ : cursorVA_;
    const Func* enclosing = fileCursorValid ? funcContaining(fileCursorVA) : nullptr;
    const uint64_t defaultStart = fileCursorValid ? fileCursorVA
        : (bin.hasEntryPoint() ? bin.entryPointVA() : bin.imageBase());

    if (emuInitRegs_.rip == 0) emuInitRegs_.rip = defaultStart;

    if (!compactDrawer) {
        char subtitle[128];
        std::snprintf(subtitle, sizeof(subtitle),
                      "Start 0x%llX  |  Copy-on-Write FILE + Active Patches  |  16 KiB Virtual Stack",
                      static_cast<unsigned long long>(emuInitRegs_.rip));
        ui::PanelHeader("Deterministic x86/x64 Snippet Emulator", subtitle);
    }

    auto runWithStepLimit = [&](uint32_t maxSteps) {
        SnippetEmulatorRequest req;
        req.startVA = emuInitRegs_.rip ? emuInitRegs_.rip : defaultStart;
        if (emuStopVaBuf_[0] != '\0') {
            char* endPtr = nullptr;
            const unsigned long long parsed = std::strtoull(emuStopVaBuf_, &endPtr, 16);
            if (endPtr && endPtr != emuStopVaBuf_) {
                req.stopVA = static_cast<uint64_t>(parsed);
                req.hasStopVA = true;
            }
        }
        req.maxSteps = std::clamp<uint32_t>(maxSteps, 1u, 512u);
        req.followInternalCalls = emuFollowCalls_;
        req.defaultExternalStubReturn = emuStubRet_;
        req.initialRegisters = emuInitRegs_;
        req.useCustomInitialRegisters = emuCustomRegs_;
        if (emuSeedRcx_[0] != '\0') req.stringSeeds.push_back({"rcx", emuSeedRcx_});
        if (emuSeedRdx_[0] != '\0') req.stringSeeds.push_back({"rdx", emuSeedRdx_});
        emuResult_ = EmulateBinarySnippet(bin, dis, req);
        emuHasResult_ = true;
        cfgVisualSig_ = ~0ull; // refresh CFG path overlay
    };

    // Controls row 1: Target & execution buttons
    if (ImGui::SmallButton("Use Cursor VA") && fileCursorValid) {
        emuInitRegs_.rip = fileCursorVA;
        emuStepCursor_ = 0;
    }
    if (enclosing) {
        ImGui::SameLine(0, 4.0f * scale);
        if (ImGui::SmallButton("Use Function Entry")) {
            emuInitRegs_.rip = enclosing->address;
            emuStepCursor_ = 0;
        }
    }
    ImGui::SameLine(0, 8.0f * scale);
    if (ui::AccentButton("Run Snippet", ui::Dim(theme::col::good(), 0.30f), nullptr, true)) {
        emuStepCursor_ = std::clamp(emuMaxSteps_, 1, 512);
        runWithStepLimit(static_cast<uint32_t>(emuStepCursor_));
    }
    ImGui::SameLine(0, 4.0f * scale);
    if (ImGui::SmallButton("Step (+1)")) {
        emuStepCursor_ = std::clamp(emuStepCursor_ + 1, 1, 512);
        runWithStepLimit(static_cast<uint32_t>(emuStepCursor_));
    }
    ImGui::SameLine(0, 4.0f * scale);
    if (ImGui::SmallButton("Reset")) {
        emuInitRegs_ = SnippetEmulatorRegisters{};
        emuInitRegs_.rip = defaultStart;
        emuStepCursor_ = 0;
        emuHasResult_ = false;
        emuResult_ = {};
        cfgVisualSig_ = ~0ull;
    }
    ImGui::SameLine(0, 8.0f * scale);
    if (ImGui::SmallButton("Seed Prereq Inputs")) {
        const auto& rep = ensureStartupRequirements(ctx);
        for (const auto& item : rep.items) {
            if (!item.validExamples.empty()) {
                if (emuSeedRcx_[0] == '\0')
                    std::snprintf(emuSeedRcx_, sizeof(emuSeedRcx_), "%s", item.validExamples.front().c_str());
                else if (emuSeedRdx_[0] == '\0')
                    std::snprintf(emuSeedRdx_, sizeof(emuSeedRdx_), "%s", item.validExamples.front().c_str());
            }
        }
    }
    ui::ItemTooltip("Populate RCX/RDX scratch string pointers with valid examples from Startup Prerequisites.");

    if (emuHasResult_ && emuResult_.ok) {
        ImGui::SameLine(0, 8.0f * scale);
        if (ImGui::SmallButton("Show Path in CFG")) {
            cfgOverlayEmulator_ = true;
            cfgVisualSig_ = ~0ull;
            mainView_ = 3;
        }
    }

    // Controls row 2: Start VA, Stop VA, Max Steps, Follow Calls, Stub Return
    ui::PushMono();
    char startBuf[32];
    std::snprintf(startBuf, sizeof(startBuf), "%llX", static_cast<unsigned long long>(emuInitRegs_.rip));
    ImGui::SetNextItemWidth(120.0f * scale);
    if (ImGui::InputText("Start VA##emu_start", startBuf, sizeof(startBuf), ImGuiInputTextFlags_CharsHexadecimal)) {
        emuInitRegs_.rip = std::strtoull(startBuf, nullptr, 16);
    }
    ImGui::SameLine(0, 8.0f * scale);
    ImGui::SetNextItemWidth(110.0f * scale);
    ImGui::InputTextWithHint("Stop VA##emu_stop", "optional hex", emuStopVaBuf_, sizeof(emuStopVaBuf_),
                             ImGuiInputTextFlags_CharsHexadecimal);
    ui::PopMono();

    ImGui::SameLine(0, 8.0f * scale);
    ImGui::SetNextItemWidth(110.0f * scale);
    ImGui::SliderInt("Budget", &emuMaxSteps_, 1, 512);
    ImGui::SameLine(0, 8.0f * scale);
    ImGui::Checkbox("Follow Calls", &emuFollowCalls_);
    ImGui::SameLine(0, 8.0f * scale);
    ImGui::Checkbox("Custom Registers", &emuCustomRegs_);

    if (emuCustomRegs_) {
        ui::PushMono();
        auto regField = [&](const char* label, uint64_t& val) {
            char buf[24];
            std::snprintf(buf, sizeof(buf), "%llX", static_cast<unsigned long long>(val));
            ImGui::SetNextItemWidth(115.0f * scale);
            if (ImGui::InputText(label, buf, sizeof(buf), ImGuiInputTextFlags_CharsHexadecimal)) {
                val = std::strtoull(buf, nullptr, 16);
            }
        };
        regField("RAX", emuInitRegs_.rax); ImGui::SameLine(0, 6.0f * scale);
        regField("RBX", emuInitRegs_.rbx); ImGui::SameLine(0, 6.0f * scale);
        regField("RCX", emuInitRegs_.rcx); ImGui::SameLine(0, 6.0f * scale);
        regField("RDX", emuInitRegs_.rdx);
        regField("RSI", emuInitRegs_.rsi); ImGui::SameLine(0, 6.0f * scale);
        regField("RDI", emuInitRegs_.rdi); ImGui::SameLine(0, 6.0f * scale);
        regField("R8 ", emuInitRegs_.r8);  ImGui::SameLine(0, 6.0f * scale);
        regField("R9 ", emuInitRegs_.r9);
        ui::PopMono();
    }

    ImGui::SetNextItemWidth(180.0f * scale);
    ImGui::InputTextWithHint("RCX String##emu_rcx", "scratch C-string for arg1...", emuSeedRcx_, sizeof(emuSeedRcx_));
    ImGui::SameLine(0, 8.0f * scale);
    ImGui::SetNextItemWidth(180.0f * scale);
    ImGui::InputTextWithHint("RDX String##emu_rdx", "scratch C-string for arg2...", emuSeedRdx_, sizeof(emuSeedRdx_));

    ImGui::Separator();

    if (!emuHasResult_) {
        ImGui::TextDisabled("Click 'Run Snippet' or 'Step (+1)' to execute up to %d instructions in an isolated CoW sandbox.",
                            emuMaxSteps_);
        return;
    }

    // Summary strip
    const auto& res = emuResult_;
    ImGui::TextColored(res.ok ? theme::col::good() : theme::col::warn(), "%s",
                       SnippetStopReasonName(res.stopReason));
    ImGui::SameLine();
    ui::PushMono();
    ImGui::TextDisabled("  Steps: %u  |  Final RIP: 0x%llX  |  RAX: 0x%llX  |  ZF=%d CF=%d SF=%d OF=%d",
                        res.stepsExecuted,
                        static_cast<unsigned long long>(res.finalVA),
                        static_cast<unsigned long long>(res.finalRegisters.rax),
                        res.finalRegisters.zf ? 1 : 0,
                        res.finalRegisters.cf ? 1 : 0,
                        res.finalRegisters.sf ? 1 : 0,
                        res.finalRegisters.of ? 1 : 0);
    ui::PopMono();

    if (!res.stubbedCalls.empty() && ImGui::TreeNodeEx("##emu_stubs", ImGuiTreeNodeFlags_None,
            "Stubbed External / IAT Calls (%zu)", res.stubbedCalls.size())) {
        ui::PushMono();
        for (const auto& c : res.stubbedCalls) {
            ImGui::Text("#%u  0x%llX -> %s(%s) => 0x%llX",
                        c.step,
                        static_cast<unsigned long long>(c.callSiteVA),
                        c.symbolOrTarget.c_str(),
                        c.argsPreview.c_str(),
                        static_cast<unsigned long long>(c.returnValue));
        }
        ui::PopMono();
        ImGui::TreePop();
    }

    ui::PushMono();
    if (ui::BeginDataTable("emu_trace_tbl", 5,
            ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 44.0f * scale);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 118.0f * scale);
        ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthFixed, 230.0f * scale);
        ImGui::TableSetupColumn("Register / Memory Delta");
        ImGui::TableSetupColumn("Flags / Note", ImGuiTableColumnFlags_WidthFixed, 175.0f * scale);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();

        ImGuiListClipper clip;
        clip.Begin(static_cast<int>(res.trace.size()));
        while (clip.Step()) {
            for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                const auto& row = res.trace[static_cast<size_t>(i)];
                ImGui::TableNextRow();
                ImGui::PushID(i);
                ImGui::TableSetColumnIndex(0);
                ImGui::TextDisabled("%u", row.step);
                ImGui::TableSetColumnIndex(1);
                char addrBuf[24];
                std::snprintf(addrBuf, sizeof(addrBuf), "0x%llX", static_cast<unsigned long long>(row.va));
                const bool sel = fileCursorValid && fileCursorVA == row.va;
                if (ImGui::Selectable(addrBuf, sel)) {
                    gotoStatic(ctx, ImageVA{row.va});
                }
                ImGui::TableSetColumnIndex(2);
                ImGui::TextUnformatted(row.instructionText.c_str());
                ImGui::TableSetColumnIndex(3);
                ImGui::TextColored(row.regDeltaSummary.empty() ? theme::col::muted() : theme::col::accent(),
                                   "%s", row.regDeltaSummary.empty() ? "-" : row.regDeltaSummary.c_str());
                ImGui::TableSetColumnIndex(4);
                std::string note = row.flagsSummary;
                if (!row.note.empty()) {
                    if (!note.empty()) note += " | ";
                    note += row.note;
                }
                ImGui::TextDisabled("%s", note.c_str());
                ImGui::PopID();
            }
        }
        ui::EndDataTable();
    }
    ui::PopMono();
}

void BinaryViewTab::renderEmulatorTab(AppContext& ctx) {
    const ImGuiTabItemFlags flags = emuFocus_ ? ImGuiTabItemFlags_SetSelected : ImGuiTabItemFlags_None;
    if (!ImGui::BeginTabItem("Emulator", nullptr, flags)) return;
    emuFocus_ = false;
    renderEmulatorWorkspace(ctx, /*compactDrawer=*/true);
    ImGui::EndTabItem();
}

} // namespace ds
