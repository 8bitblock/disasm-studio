// Production source-navigation regression. Authored source maps and real FILE
// instructions enter through the canonical result owner before rendering.
static void checkPseudocodeSourceScroll(const std::string& path) { ds::DecompilerUiFixtureAccess::checkPseudocodeSourceScroll(path); }

void ds::DecompilerUiFixtureAccess::checkPseudocodeSourceScroll(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    Fixture f(path);
    f.tab->functions_ = {{0, "source_navigation", 4096}};
    ++f.tab->functionsGen_; f.tab->funcIndexDirty_ = true;
    f.tab->setStaticCursor(ImageVA{300});
    DecompResult result;
    result.text = "void source_navigation()\n{\n";
    result.lineVA = {0, 0}; result.lineOrigins = {{}, {}};
    for (unsigned i = 0; i < 200; ++i) {
        result.text += "    value += " + std::to_string(i) + ";\n";
        result.lineVA.push_back(i * 2);
        result.lineOrigins.push_back({i * 2, true, SourceOriginGranularity::Instruction});
    }
    result.text += "}\n"; result.lineVA.push_back(0); result.lineOrigins.push_back({});
    size_t available = 0;
    const auto* bytes = f.ctx.staticBinary().ptrFromVA(0, available);
    CHECK(bytes && available >= 4096);
    if (!bytes || available < 4096) return;
    result.instructions = f.ctx.staticDisassembler()->disassemble(bytes, 4096, 0, 4096);
    CHECK(!result.instructions.empty() && result.instructions.front().address == 0);
    auto publish = [&] {
        f.tab->refreshTypeAnnotations(f.ctx);
        f.tab->refreshDecompileBindings(f.ctx, 0);
        StaticDecompileUiFixtureAccess::ownership(*f.tab, f.ctx, true);
        StaticDecompileUiFixtureAccess::seed(*f.tab, f.ctx, 0,
            StaticDecompileUiFixtureAccess::context(*f.tab, false), result);
        CHECK(f.tab->staticDecompile_.current() != nullptr);
        f.tab->publishStaticDecompileDisplay();
    };
    f.tab->pseudoLang_ = 1;
    publish();
    CHECK(f.tab->decompSourceScrollLine() > 100);
    auto child = [](const char* part) -> ImGuiWindow* {
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->Active && std::strstr(window->Name, "Source scroll QA") && std::strstr(window->Name, part)) return window;
        return nullptr;
    };
    auto paint = [&](bool split = true) {
        frame([&] { if (split) f.tab->renderDecompiler(f.ctx); else f.tab->renderPseudocode(f.ctx); },
              "Source scroll QA", ImVec2(1100, 600));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paint(); paint(); paint();
    auto* left = child("##decleft"); auto* assembly = child("##decasm");
    CHECK(left && assembly);
    if (!left || !assembly) return;
    CHECK(left->Scroll.y > 500 && assembly->Scroll.y > 500);
    CHECK(f.tab->decompSplitScrollConsumed_ == f.tab->decompScrollGeneration_);
    CHECK(f.tab->decompAsmScrollConsumed_ == f.tab->decompScrollGeneration_);

    // A stable selection does not undo the user's independent pane scrolling.
    const auto generation = f.tab->decompScrollGeneration_;
    ImGui::SetScrollY(left, 0); ImGui::SetScrollY(assembly, 0);
    paint(); paint();
    CHECK(left->Scroll.y < 1 && assembly->Scroll.y < 1);
    CHECK(f.tab->decompScrollGeneration_ == generation);
    // Explicit same-address navigation intentionally recenters both panes once.
    f.tab->requestDecompSourceScroll(300);
    paint(); paint();
    CHECK(left->Scroll.y > 500 && assembly->Scroll.y > 500);

    // Language conversion changes line indices but retains the selected source.
    f.tab->pseudoLang_ = 0; f.tab->publishStaticDecompileDisplay();
    paint(); paint();
    CHECK(f.tab->decompSourceScrollLine() == 152 && left->Scroll.y > 500);
    // Empty worker placeholders must not lose a later selection, and the result
    // publication recenters on that selection rather than its function start.
    f.tab->retireStaticDecompilation();
    f.tab->setStaticCursor(ImageVA{100});
    paint();
    CHECK(f.tab->decompPending_);
    CHECK(f.tab->decompScrollValid_ && f.tab->decompScrollVA_ == 100);
    f.tab->pseudoLang_ = 1; publish();
    paint(); paint();
    CHECK(f.tab->decompScrollVA_ == 100 && f.tab->decompSplitScrollConsumed_ == f.tab->decompScrollGeneration_);
    CHECK(left->Scroll.y > 100 && assembly->Scroll.y > 100);

    // VA zero is a mapped instruction, not an absent navigation request.
    f.tab->setStaticCursor(ImageVA{0}); paint(); paint();
    CHECK(f.tab->decompScrollValid_ && f.tab->decompScrollVA_ == 0);
    CHECK(f.tab->decompLineOrigins_[f.tab->decompSourceScrollLine()].valid);
    CHECK(left->Scroll.y < 1 && assembly->Scroll.y < 1);
    f.tab->setStaticCursor(ImageVA{300}); paint(false); paint(false);
    auto* single = child("/decomp_");
    CHECK(single && single->Scroll.y > 500);
    if (single) {
        ImGui::SetScrollY(single, 0); paint(false); paint(false);
        CHECK(single->Scroll.y < 1);
    }
    // The compact Assembly pane must reach an explicitly owned distant chunk,
    // using only the worker's retained instructions for those two chunks.
    f.tab->functions_[0].size = 65536;
    f.tab->functions_[0].chunks = {{0, 4096}, {30000, 16}};
    ++f.tab->functionsGen_; f.tab->funcIndexDirty_ = true;
    f.tab->invalidateNameDependentCaches();
    f.tab->setStaticCursor(ImageVA{30000});
    result.lineVA[152] = 30000;
    result.lineOrigins[152] = {30000, true, SourceOriginGranularity::Instruction};
    const auto* distantBytes = f.ctx.staticBinary().ptrFromVA(30000, available);
    CHECK(distantBytes && available >= 16);
    if (!distantBytes || available < 16) return;
    const auto distant = f.ctx.staticDisassembler()->disassemble(distantBytes, 16, 30000, 16);
    result.instructions.insert(result.instructions.end(), distant.begin(), distant.end());
    publish();
    f.tab->requestDecompSourceScroll(30000);
    paint(); paint();
    CHECK(f.tab->decompAsmScrollConsumed_ == f.tab->decompScrollGeneration_);
    // An interior byte scrolls within the stream decoded from that proven
    // preceding origin rather than establishing a different instruction start.
    f.tab->setStaticCursor(ImageVA{30001}); paint(); paint();
    CHECK(f.tab->decompAsmScrollConsumed_ == f.tab->decompScrollGeneration_);
    // Synthetic braces cannot win over an exact validity-bearing VA-zero line.
    f.tab->requestDecompSourceScroll(0);
    CHECK(f.tab->decompSourceScrollLine() >= 0);
    f.tab->retireStaticDecompilation();
    CHECK(!f.tab->decompScrollValid_ && f.tab->decompSourceScrollLine() == -1);
}
