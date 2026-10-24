// Production decoder + selected-instruction inspector. Explanations must stay
// available when compact listing hints are disabled or notes occupy that row.
#include "ui_capture.h"
void ds::ListingUiFixtureAccess::checkInstructionLearning(const std::string& path) {
    Fixture f(path);
    const uint8_t code[] = {
        0x0f, 0xb6, 0xc1,       // +0  movzx eax,cl
        0x0f, 0xbe, 0xc1,       // +3  movsx eax,cl
        0x88, 0xcc,             // +6  mov ah,cl
        0xd1, 0xe8,             // +8  shr eax,1
        0xd1, 0xf8,             // +10 sar eax,1
        0x83, 0xf8, 0x00,       // +12 cmp eax,0
        0x89, 0xc1,             // +15 mov ecx,eax (preserves condition)
        0x75, 0x02,             // +17 jne +21
        0x90, 0x90, 0xc3,
        0xff, 0xc0,             // +22 inc eax (legacy gloss; typed effects remain partial)
        0x50                    // +24 push rax (legacy gloss + implicit memory write)
    };
    CHECK(f.ctx.writeStaticImage(kTarget, code, sizeof(code)) == sizeof(code));
    f.tab->functions_ = {{20 * 4096, "instruction_learning", 4096}};
    f.tab->functions_[0].analystDefined = true;
    ++f.tab->functionsGen_; f.tab->funcIndexDirty_ = true;
    f.layout();
    auto* page = f.tab->ensureListingCodePage(f.ctx, 20);
    CHECK(page != nullptr);
    if (!page) return;
    // The fixture's bytes start at an explicit trusted test root; no alignment
    // guess is involved in this sequence consumed by the local-producer view.
    CHECK(page->boundaryExact);
    f.tab->showHints_ = false;
    f.tab->showFnNotes_ = true;
    f.tab->comments_[kTarget] = "Analyst note takes priority in the compact listing";
    f.tab->functionsDirty_ = false;
    std::string visible;
    auto paint = [&](ImVec2 size = ImVec2(720, 1600), bool scrollToLesson = false) {
        frame([&] {
            if (scrollToLesson) ImGui::SetScrollY(ImGui::GetScrollMaxY());
            f.tab->frameSnap_ = &f.detached;
            ImGui::LogToBuffer();
            f.tab->renderEvidenceInspectorContent(f.ctx);
            visible = ImGui::GetCurrentContext()->LogBuffer.c_str();
            ImGui::LogFinish();
        }, "Instruction learning QA", size);
        CHECK(ImGui::GetCurrentContext()->ErrorCountCurrentFrame == 0);
    };
    auto select = [&](uint64_t offset) { f.tab->setStaticCursor(ImageVA{kTarget + offset}); paint(); };
    select(0);
    CHECK(visible.find("zero-extend cl (8-bit to 32-bit)") != std::string::npos);
    CHECK(visible.find("clears bits 63:32 of rax") != std::string::npos);
    CHECK(!f.tab->showHints_ && f.tab->showFnNotes_);
    select(3);
    CHECK(visible.find("sign-extend cl (8-bit to 32-bit)") != std::string::npos);
    CHECK(visible.find("source sign bit is copied") != std::string::npos);
    select(6);
    CHECK(visible.find("bits 15:8 of rax; other bits are preserved") != std::string::npos);
    select(8);
    CHECK(visible.find("logical right shift") != std::string::npos);
    CHECK(visible.find("zero-fill high bits") != std::string::npos);
    select(10);
    CHECK(visible.find("arithmetic right shift") != std::string::npos);
    CHECK(visible.find("sign-fill high bits") != std::string::npos);
    CHECK(visible.find("Potential flag writes") != std::string::npos);
    select(17);
    CHECK(visible.find("Local flag producer") != std::string::npos);
    CHECK(visible.find("compare eax") != std::string::npos);
    CHECK(visible.find("Alternate entry paths") != std::string::npos);
    CHECK(visible.find("Taken destination") != std::string::npos);
    CHECK(visible.find("Not-taken destination") != std::string::npos);
    CHECK(visible.find("Branch outcome unknown") != std::string::npos);
    CHECK(visible.find("FILE bytes do not provide current register values") != std::string::npos);
    CHECK(visible.find("Jump will be taken") == std::string::npos);
    select(22);
    CHECK(visible.find("increment eax by 1 (32-bit); CF is preserved") != std::string::npos);
    CHECK(visible.find("not modeled") != std::string::npos);
    CHECK(visible.find("clears bits 63:32 of rax") != std::string::npos);
    select(24);
    CHECK(visible.find("push rax") != std::string::npos);
    CHECK(visible.rfind("push rax") != visible.find("push rax")); // Raw instruction plus readable explanation.
    CHECK(visible.find("not modeled") != std::string::npos);
    CHECK(visible.find("Memory effects: writes memory") != std::string::npos);
    select(17);

    // Stale cached predecessors are not shown as a current source of flags.
    f.tab->functionsDirty_ = true;
    paint();
    CHECK(visible.find("Local flag producer") == std::string::npos);
    CHECK(visible.find("No current exact predecessor sequence") != std::string::npos);
    f.tab->functionsDirty_ = false;

    // The handoff carries the exact FILE instruction and full explanation.
    select(3);
    ImGuiWindow* window = ImGui::FindWindowByName("Instruction learning QA");
    CHECK(window != nullptr);
    if (window) {
        ImGui::FocusWindow(window);
        ImGui::ActivateItemByID(window->GetID("Ask Cortex about this instruction"));
        paint();
        CHECK(f.ctx.requestedCortexQuestion);
        CHECK(f.ctx.cortexContext.scope == CortexScope::Instruction);
        CHECK(f.ctx.cortexContext.hasAddress && f.ctx.cortexContext.address == kTarget + 3);
        CHECK(f.ctx.cortexContext.instructionExplanation.find("sign-extend") != std::string::npos);
        CHECK(f.ctx.cortexContext.instructionExplanation.find("clears bits 63:32") != std::string::npos);
        CHECK(f.ctx.requestedTab == "Cortex");
    }
    ImGui::ClearActiveID();
    char captureDirectory[2048]{};
    const DWORD captureLength = GetEnvironmentVariableA("DS_LEARNING_CAPTURE_DIR", captureDirectory, sizeof(captureDirectory));
    if (captureLength && captureLength < sizeof(captureDirectory)) {
        const auto previousTheme = theme::CurrentTheme();
        const std::filesystem::path directory(captureDirectory);
        std::filesystem::create_directories(directory);
        for (const auto palette : {theme::ThemeId::Light, theme::ThemeId::Midnight}) {
            theme::ApplyTheme(palette);
            const char* paletteName = palette == theme::ThemeId::Light ? "light" : "midnight";
            for (const ImVec2 size : {ImVec2(900, 700), ImVec2(1440, 900)}) {
                for (const bool branch : {false, true}) {
                    f.tab->setStaticCursor(ImageVA{kTarget + (branch ? 17 : 3)});
                    paint(size, true); paint(size, true); paint(size, true);
                    std::string error;
                    const std::string name = std::string(branch ? "decision-" : "instruction-") + paletteName + "-" +
                        std::to_string(static_cast<int>(size.x)) + ".bmp";
                    const bool captured = ds::test::captureUiFrame(directory / name, &error);
                    if (!captured) std::printf("Learning capture %s: %s\n", name.c_str(), error.c_str());
                    CHECK(captured);
                }
            }
        }
        theme::ApplyTheme(previousTheme);
    }

    // ARM copy semantics use their own register width; x86-only register
    // extension claims must not leak into the architecture-specific explanation.
    Fixture arm(path);
    CHECK(arm.ctx.setStaticDecoderConfiguration(Engine::Capstone, Arch::ARM));
    arm.tab->synchronizeDocumentImage(arm.ctx);
    arm.ctx.staticAnalysis().cancelAndWaitIdle();
    const uint8_t armCode[] = {0x01, 0x00, 0xa0, 0xe3}; // mov r0,#1
    CHECK(arm.ctx.writeStaticImage(kTarget, armCode, sizeof(armCode)) == sizeof(armCode));
    arm.tab->functions_ = {{20 * 4096, "arm_instruction_learning", 4096}};
    arm.tab->functions_[0].analystDefined = true;
    ++arm.tab->functionsGen_; arm.tab->funcIndexDirty_ = true;
    arm.layout();
    auto* armPage = arm.tab->ensureListingCodePage(arm.ctx, 20);
    CHECK(armPage != nullptr);
    if (armPage) {
        CHECK(armPage->boundaryExact);
        arm.tab->showHints_ = false;
        arm.tab->setStaticCursor(ImageVA{kTarget});
        frame([&] {
            arm.tab->frameSnap_ = &arm.detached;
            ImGui::LogToBuffer();
            arm.tab->renderEvidenceInspectorContent(arm.ctx);
            visible = ImGui::GetCurrentContext()->LogBuffer.c_str();
            ImGui::LogFinish();
        }, "ARM instruction learning QA", ImVec2(720, 1600));
        CHECK(visible.find("32-bit copy") != std::string::npos);
        CHECK(visible.find("clears bits 63:32 of rax") == std::string::npos);
        CHECK(ImGui::GetCurrentContext()->ErrorCountCurrentFrame == 0);
    }
}
