// Real decoder -> data flow -> source map -> production UI. No target executes.
void ds::DecompilerUiFixtureAccess::checkSubstitutionEvidenceUi(const std::string& path) {
    const auto savedTheme = theme::CurrentTheme();
    const float savedScale = theme::UiScale();
    theme::SetUiScale(1.0f);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys(); ImGui::GetIO().ClearInputMouse();
    Fixture f(path);
    const uint8_t code[] = {0xB8,7,0,0,0, 0x89,0xC1, 0x89,0xC8, 0xC3};
    CHECK(f.ctx.writeStaticImage(kTarget, code, sizeof(code)) == sizeof(code));
    DecompileOptions options;
    options.target = {Arch::X64, DecompileABI::Win64};
    const auto result = DecompileWithMap(BuildCFG(code, sizeof(code), kTarget,
                                                 *f.ctx.staticDisassembler(), 100), options);
    f.tab->functions_ = {{kTarget, "constant_copy_chain", sizeof(code)}};
    ++f.tab->functionsGen_; f.tab->funcIndexDirty_ = true;
    f.tab->functionsDirty_ = false;
    f.tab->refreshTypeAnnotations(f.ctx);
    StaticDecompileUiFixtureAccess::ownership(*f.tab,f.ctx,true);
    f.tab->refreshDecompileBindings(f.ctx,kTarget);
    StaticDecompileUiFixtureAccess::seed(*f.tab,f.ctx,kTarget, StaticDecompileUiFixtureAccess::context(*f.tab,false),result);
    // Accept, project, then select: production publication retires line selection.
    // Setting only the display fields would be overwritten by the next frame.
    f.tab->publishStaticDecompileDisplay();
    CHECK(f.tab->staticDecompile_.state() == StaticDecompileState::Ready);
    CHECK(f.tab->decompValid_ && !f.tab->decompPending_);
    auto selectReturn = [&] {
        f.tab->decompExplanationLine_ = -1;
        for (size_t i = 0; i < f.tab->decompLines_.size(); ++i)
            if (f.tab->decompLines_[i].find("return ") != std::string::npos)
                f.tab->decompExplanationLine_ = static_cast<int>(i);
        CHECK(f.tab->decompExplanationLine_ >= 0);
    };
    std::string text;
    ImVec2 size(900, 600);
    auto paint = [&] {
        frame([&] {
            ImGui::LogToBuffer();
            f.tab->renderDecompiler(f.ctx);
            text = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
        }, "Substitution evidence QA", size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    char captureDirectory[2048]{};
    const DWORD captureLength = GetEnvironmentVariableA("DS_LEARNING_CAPTURE_DIR", captureDirectory, sizeof(captureDirectory));
    for (int language : {0, 1}) {
        f.tab->pseudoLang_ = language;
        f.tab->publishStaticDecompileDisplay(); selectReturn();
        f.tab->setStaticCursor(ImageVA{kTarget}); f.tab->mainView_ = 1;
        for (const auto palette : {theme::ThemeId::Light, theme::ThemeId::Midnight}) {
            theme::ApplyTheme(palette);
            for (const auto viewport : {ImVec2(900, 600), ImVec2(1440, 900)}) {
                size = viewport; paint(); paint();
                CHECK(text.find("How values were substituted") != std::string::npos);
                CHECK(text.find("Constant") != std::string::npos);
                CHECK(text.find("individual constant/copy substitutions are not retained") == std::string::npos);
                CHECK(!f.tab->decompSubstitutionRows_.empty());
                CHECK(!f.tab->decompSubstitutionIncomplete_);
                ImGuiWindow* left = WorkbenchUiFixtureAccess::releaseWindow("##decleft");
                ImGuiWindow* right = WorkbenchUiFixtureAccess::releaseWindow("##decright");
                CHECK(left && right && left->Size.y > 100 && right->Size.y > 100);
                ImGuiWindow* assembly = WorkbenchUiFixtureAccess::releaseWindow("##decasm");
                CHECK(assembly && !assembly->SkipItems && assembly->ContentSize.y > 0 &&
                    assembly->DrawList->VtxBuffer.Size > 80);
                CHECK(left && !left->SkipItems && left->ContentSize.y > 0 && left->DrawList->VtxBuffer.Size > 80);
                CHECK(f.tab->decompDisplay_.instructions.size() == 4);
                CHECK(f.tab->decompText_.find("return 7") != std::string::npos);
                CHECK(text.find("4 analyzed instructions / FILE") != std::string::npos);
                if (captureLength && captureLength < sizeof(captureDirectory)) {
                    const std::filesystem::path directory(captureDirectory);
                    std::filesystem::create_directories(directory);
                    const std::string name = std::string("substitutions-") + (language ? "python-" : "c-") +
                        (palette == theme::ThemeId::Light ? "light-" : "midnight-") + std::to_string(static_cast<int>(size.x)) + ".bmp";
                    std::string error;
                    CHECK(ds::test::captureUiFrame(directory / name, &error));
                }
            }
        }
    }
    if (f.tab->decompExplanationLine_ < 0) return;
    const auto origin = f.tab->decompLineOrigins_[static_cast<size_t>(f.tab->decompExplanationLine_)];
    CHECK(origin.substitutionReport != nullptr);
    if (!origin.substitutionReport) return;
    const auto& report = *origin.substitutionReport;
    bool sawDefinition = false, sawConstant = false;
    for (auto id : f.tab->decompSubstitutionRows_) {
        const auto& event = report.events[id - 1];
        sawDefinition |= event.kind == SubstitutionKind::Definition && event.definitionValid && event.definitionVA == kTarget;
        sawConstant |= event.kind == SubstitutionKind::Constant && event.consumerValid;
    }
    CHECK(sawDefinition && sawConstant);
    // The same production component in an unconstrained window lets us exercise
    // its actual buttons, including roots/parents and the two navigation links.
    auto panel = [&](ImGuiID activate = 0) {
        if (activate) {
            ImGui::FocusWindow(ImGui::FindWindowByName("Substitution links QA"));
            ImGui::ActivateItemByID(activate);
        }
        frame([&] {
            ImGui::LogToBuffer(); f.tab->renderSubstitutionEvidence(origin);
            text = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
        }, "Substitution links QA", ImVec2(1440, 900));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    panel(); panel();
    ImGuiWindow* owner = ImGui::FindWindowByName("Substitution links QA");
    CHECK(owner != nullptr);
    if (owner) {
        const ImGuiID scope = owner->GetID("substitutions");
        const auto selected = f.tab->decompSubstitutionSelected_;
        CHECK(selected > 0 && selected <= report.events.size());
        if (selected && selected <= report.events.size()) {
            const auto& event = report.events[selected - 1];
            if (event.consumerValid) {
                char label[64]; std::snprintf(label, sizeof(label), "Use FILE 0x%llX", static_cast<unsigned long long>(event.consumerVA));
                panel(ImHashStr(label, 0, scope));
                CHECK(f.tab->mainView_ == 0 && f.tab->cursorVA_ == event.consumerVA);
            }
        }
        auto definition = std::find_if(f.tab->decompSubstitutionRows_.begin(), f.tab->decompSubstitutionRows_.end(), [&](auto id) {
            return report.events[id - 1].definitionValid && report.events[id - 1].definitionVA == kTarget;
        });
        if (definition != f.tab->decompSubstitutionRows_.end()) {
            f.tab->decompSubstitutionSelected_ = *definition; panel();
            char label[64]; std::snprintf(label, sizeof(label), "Definition FILE 0x%llX", static_cast<unsigned long long>(kTarget));
            panel(ImHashStr(label, 0, scope));
            CHECK(f.tab->mainView_ == 0 && f.tab->cursorVA_ == kTarget);
        }
        auto consumer = std::find_if(f.tab->decompSubstitutionRows_.begin(), f.tab->decompSubstitutionRows_.end(), [&](auto id) {
            return !report.events[id - 1].parents.empty();
        });
        CHECK(consumer != f.tab->decompSubstitutionRows_.end());
        if (consumer != f.tab->decompSubstitutionRows_.end()) {
            f.tab->decompSubstitutionSelected_ = *consumer; panel();
            const auto parent = report.events[*consumer - 1].parents[0];
            const auto kind = report.events[parent - 1].kind;
            const char* kindText = kind == SubstitutionKind::Constant ? "Constant" :
                kind == SubstitutionKind::Copy ? "Copy" : kind == SubstitutionKind::Expression ? "Expression" : "Definition";
            char label[64]; std::snprintf(label, sizeof(label), "#%u %s##parent0", parent, kindText);
            panel(ImHashStr(label, 0, scope));
            CHECK(f.tab->decompSubstitutionSelected_ == parent);
        }
    }
    const uint8_t copies[] = {0x48,0x89,0xC8, 0x48,0x89,0xC2, 0x48,0x89,0xD0, 0xC3};
    CHECK(f.ctx.writeStaticImage(kTarget, copies, sizeof(copies)) == sizeof(copies));
    const auto copyResult = DecompileWithMap(BuildCFG(copies, sizeof(copies), kTarget,
                                                     *f.ctx.staticDisassembler(), 100), options);
    f.tab->applyDecompLang(copyResult); selectReturn();
    bool sawCopy = false;
    if (f.tab->decompExplanationLine_ >= 0) {
        const auto copyOrigin = f.tab->decompLineOrigins_[static_cast<size_t>(f.tab->decompExplanationLine_)];
        frame([&] { f.tab->renderSubstitutionEvidence(copyOrigin); }, "Substitution copy QA");
        if (copyOrigin.substitutionReport)
            for (auto id : f.tab->decompSubstitutionRows_)
                sawCopy |= copyOrigin.substitutionReport->events[id - 1].kind == SubstitutionKind::Copy;
    }
    CHECK(sawCopy);
    const uint8_t narrow[] = {0x48,0xB8,1,0,0,0,1,0,0,0, 0x89,0xC3, 0x89,0xD8, 0xC3};
    CHECK(f.ctx.writeStaticImage(kTarget, narrow, sizeof(narrow)) == sizeof(narrow));
    const auto narrowResult = DecompileWithMap(BuildCFG(narrow, sizeof(narrow), kTarget,
                                                       *f.ctx.staticDisassembler(), 100), options);
    f.tab->applyDecompLang(narrowResult); selectReturn();
    bool sawNarrowSlice = false;
    if (f.tab->decompExplanationLine_ >= 0) {
        const auto narrowOrigin = f.tab->decompLineOrigins_[static_cast<size_t>(f.tab->decompExplanationLine_)];
        frame([&] {
            ImGui::LogToBuffer(); f.tab->renderSubstitutionEvidence(narrowOrigin);
            text = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
        }, "Substitution width QA");
        if (narrowOrigin.substitutionReport)
            for (auto id : f.tab->decompSubstitutionRows_) {
                const auto& event = narrowOrigin.substitutionReport->events[id - 1];
                // The current lifter retains the precise cast rather than evaluating
                // it to a literal. Its expression evidence must show the consumed
                // EAX slice and the real full-width definition.
                sawNarrowSlice |= event.kind == SubstitutionKind::Expression && event.widthBits == 32 &&
                    event.replacement == "(uint32_t)(0x100000001)" && event.definitionValid &&
                    event.definitionVA == kTarget && event.consumerValid && event.consumerVA == kTarget + 10;
                CHECK(!(event.kind == SubstitutionKind::Constant && event.widthBits == 32 && event.replacement == "0x100000001"));
            }
        CHECK(text.find("Replacement: (uint32_t)(0x100000001)") != std::string::npos);
    }
    CHECK(sawNarrowSlice);
    // Authored malformed/cyclic evidence checks the bounded UI traversal, not
    // the analysis results. Both limitations must remain visible and finite.
    SourceOrigin authored;
    auto cyclic = std::make_shared<SubstitutionReport>();
    cyclic->events.resize(2);
    cyclic->events[0].parents = {2, 999}; cyclic->events[1].parents = {1};
    cyclic->events[0].alternatives = true;
    authored.substitutionReport = cyclic; authored.substitutions.roots = {1};
    frame([&] {
        ImGui::LogToBuffer(); f.tab->renderSubstitutionEvidence(authored);
        text = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
    }, "Substitution bounds QA");
    CHECK(f.tab->decompSubstitutionRows_.size() == 2);
    CHECK(f.tab->decompSubstitutionIncomplete_ && f.tab->decompSubstitutionCycle_);
    CHECK(text.find("Substitution evidence is partial.") != std::string::npos);
    CHECK(text.find("executed predecessor is unknown") != std::string::npos);
    CHECK(text.find("Loop-carried definitions form a cycle") != std::string::npos);
    f.tab->decompHoverVA_ = kTarget;
    f.tab->decompHoverValid_ = true;
    f.tab->decompHoverOrigin_ = {kTarget, true, SourceOriginGranularity::Instruction, 1};
    f.tab->setDecompContent("", {});
    CHECK(!f.tab->decompHoverValid_ && f.tab->decompHoverVA_ == 0 && !f.tab->decompHoverOrigin_.valid);
    CHECK(!f.tab->decompSubstitutionReport_ && f.tab->decompSubstitutionRows_.empty());
    CHECK(f.tab->decompSubstitutionSelected_ == 0);
    CHECK(f.ctx.debug.snapshot().state == DbgState::Detached);
    ImGui::ClearActiveID(); ImGui::GetIO().ClearInputKeys(); ImGui::GetIO().ClearInputMouse();
    theme::SetUiScale(savedScale); theme::ApplyTheme(savedTheme);
}
