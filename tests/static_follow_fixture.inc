// Shared FILE follow semantics against the real decoder, retained listing
// snapshots, ImGui actions, and document navigation. No process is attached.
static void checkStaticFollowWorkflow(const std::string& originalPath) { ds::NavigationUiFixtureAccess::checkStaticFollowWorkflow(originalPath); }

void ds::NavigationUiFixtureAccess::checkStaticFollowWorkflow(const std::string& originalPath) {
    const std::string path = originalPath + ".follow.raw";
    std::vector<uint8_t> bytes(128 * 4096, 0x90);
    const auto put = [&](uint64_t address, std::initializer_list<uint8_t> instruction) {
        std::copy(instruction.begin(), instruction.end(), bytes.begin() + address);
    };
    const auto relative = [&](uint64_t address, std::initializer_list<uint8_t> opcode, uint64_t target) {
        put(address, opcode);
        const int32_t displacement = static_cast<int32_t>(target - (address + opcode.size() + 4));
        std::memcpy(bytes.data() + address + opcode.size(), &displacement, sizeof(displacement));
    };
    relative(kTarget, {0xE9}, 0);                         // jmp VA 0
    relative(kTarget + 0x20, {0x8B, 0x05}, 0);           // mov eax, [rip + disp]
    relative(kTarget + 0x40, {0x48, 0x8D, 0x05}, 0x200); // lea rax, [rip + disp]
    relative(kTarget + 0x60, {0xFF, 0x15}, 0x300);       // call through a FILE slot
    put(kTarget + 0x80, {0x8B, 0x00});                   // mov eax, [rax]
    put(kTarget + 0xA0, {0x64, 0x8B, 0x04, 0x25, 0, 0, 0, 0}); // FS-dependent read
    put(kTarget + 0xC0, {0xB8, 0, 0, 0, 0});           // scalar zero, not a pointer
    relative(kTarget + 0xE0, {0x8B, 0x05}, bytes.size() + 0x100);
    relative(kTarget + 0x100, {0xE9}, kTarget + 0x120);
    relative(kTarget + 0x120, {0xE9}, kTarget + 0x140);
    {
        std::ofstream output(path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }

    for (bool full : {true, false}) {
        Fixture f(path, full);
        const auto unchangedAfterRefusal = [&](uint64_t source) {
            const auto current = f.tab->navigation_->current();
            const auto back = f.tab->navigation_->backStack();
            const auto forward = f.tab->navigation_->forwardStack();
            const int view = f.tab->mainView_;
            const uint64_t cursor = f.tab->cursorVA_;
            CHECK(!f.tab->followStaticInstruction(f.ctx, source));
            CHECK(f.tab->navigation_->current() == current);
            CHECK(f.tab->navigation_->backStack() == back);
            CHECK(f.tab->navigation_->forwardStack() == forward);
            CHECK(f.tab->mainView_ == view && f.tab->cursorVA_ == cursor);
        };
        frame([&] {
            f.select({kTarget});
            CHECK(!f.tab->listingInstructionBoundaryExact(kTarget));
            unchangedAfterRefusal(kTarget); // windowed and full provisional rows
            CHECK(f.tab->acceptListingInstructionBoundary(f.ctx, kTarget));
            CHECK(f.tab->followStaticInstruction(f.ctx, kTarget));
            CHECK(f.tab->mainView_ == 0 && f.tab->cursorValid_ && f.tab->cursorVA_ == 0);
            CHECK(!f.tab->cursorLive_);
            f.tab->navBack();
            CHECK(f.tab->mainView_ == 0 && f.tab->cursorVA_ == kTarget);
            f.tab->navForward();
            CHECK(f.tab->cursorVA_ == 0);

            for (const auto [source, target] : std::initializer_list<std::pair<uint64_t, uint64_t>>{
                    {kTarget + 0x20, 0}, {kTarget + 0x40, 0x200}, {kTarget + 0x60, 0x300}}) {
                f.tab->mainView_ = 0;
                f.tab->setStaticCursor(ImageVA{kTarget + 8}); // context action must anchor its own source
                f.select({source});
                CHECK(f.tab->acceptListingInstructionBoundary(f.ctx, source));
                CHECK(f.tab->followStaticInstruction(f.ctx, source));
                CHECK(f.tab->mainView_ == 2 && f.tab->cursorValid_ && f.tab->cursorVA_ == target);
                CHECK(f.tab->navigation_->current().addressSpace() == DocumentAddressSpace::File);
                CHECK(f.tab->navigation_->current().view == DocumentView::Hex);
                f.tab->navBack();
                CHECK(f.tab->mainView_ == 0 && f.tab->cursorVA_ == source);
                f.tab->navForward();
                CHECK(f.tab->mainView_ == 2 && f.tab->cursorVA_ == target);
            }
            f.tab->mainView_ = 0;
            f.tab->setStaticCursor(ImageVA{kTarget});
            for (uint64_t source : {kTarget + 0x80, kTarget + 0xA0, kTarget + 0xC0, kTarget + 0xE0}) {
                f.select({source});
                CHECK(f.tab->acceptListingInstructionBoundary(f.ctx, source));
                unchangedAfterRefusal(source);
            }

            // Typed decoder pointers are allowed, ordinary immediates are not.
            Instruction pointer;
            pointer.mnemonic = "push.s";
            TypedOperand operand;
            operand.kind = OperandKind::Pointer;
            operand.immediate = 0;
            pointer.typedOperands = {operand};
            DocumentLocation destination;
            std::string error;
            CHECK(f.tab->staticInstructionFollowDestination(f.ctx, pointer, destination, error));
            CHECK(destination.valid() && destination.va() == 0 && destination.view == DocumentView::Hex);
            operand.immediate = 0x200;
            pointer.typedOperands.push_back(operand);
            CHECK(!f.tab->staticInstructionFollowDestination(f.ctx, pointer, destination, error));
            pointer.typedOperands.back().immediate = 0;
            CHECK(f.tab->staticInstructionFollowDestination(f.ctx, pointer, destination, error));
            pointer.typedOperands.front().kind = OperandKind::Immediate;
            pointer.typedOperands.resize(1);
            CHECK(!f.tab->staticInstructionFollowDestination(f.ctx, pointer, destination, error));
            pointer.typedOperands.front().kind = OperandKind::Pointer;
            pointer.typedOperands.front().pcRelative = true;
            CHECK(!f.tab->staticInstructionFollowDestination(f.ctx, pointer, destination, error));

            // A direct target wins even when another operand cannot be resolved.
            pointer.flow.kind = FlowKind::DirectCall;
            pointer.flow.directTargetValid = true;
            pointer.flow.directTarget = 0;
            pointer.typedOperands.front().kind = OperandKind::Memory;
            pointer.typedOperands.front().baseRegister = "rax";
            CHECK(f.tab->staticInstructionFollowDestination(f.ctx, pointer, destination, error));
            CHECK(destination.va() == 0 && destination.view == DocumentView::Assembly);

            // Retained instruction bytes and decoder identity must still match.
            f.select({kTarget});
            const uint8_t changed = 0x90;
            CHECK(f.ctx.writeStaticImage(kTarget, &changed, 1) == 1);
            unchangedAfterRefusal(kTarget);
        });
    }

    // Exercise real keyboard dispatch and native context/double-click actions.
    for (bool full : {true, false}) {
        Fixture f(path, full);
        CHECK(f.clickRow(kTarget, false));
        CHECK(f.tab->acceptListingInstructionBoundary(f.ctx, kTarget));
        f.key(ImGuiKey_Enter);
        CHECK(f.tab->mainView_ == 0 && f.tab->cursorVA_ == 0);

        f.tab->navigateToStaticView(ImageVA{kTarget + 0x20}, DocumentView::Assembly);
        CHECK(f.clickRow(kTarget + 0x20, false));
        CHECK(f.tab->acceptListingInstructionBoundary(f.ctx, kTarget + 0x20));
        CHECK(f.clickRow(kTarget + 0x20, false, ImGuiMouseButton_Right));
        f.assemblyFrame();
        CHECK(!GImGui->OpenPopupStack.empty());
        if (!GImGui->OpenPopupStack.empty()) {
            ImGuiWindow* popup = GImGui->OpenPopupStack.back().Window;
            CHECK(popup != nullptr);
            if (popup) {
                ImGui::FocusWindow(popup);
                ImGui::ActivateItemByID(popup->GetID("Follow operand in Hex"));
                f.assemblyFrame();
            }
        }
        CHECK(f.tab->mainView_ == 2 && f.tab->cursorVA_ == 0);
        ImGui::ClosePopupsOverWindow(nullptr, false);
        f.tab->navBack();
        CHECK(f.tab->mainView_ == 0 && f.tab->cursorVA_ == kTarget + 0x20);

        f.tab->navigateToStaticView(ImageVA{kTarget + 0x40}, DocumentView::Assembly);
        CHECK(f.clickRow(kTarget + 0x40, false));
        CHECK(f.tab->acceptListingInstructionBoundary(f.ctx, kTarget + 0x40));
        // Two clicks at the actual logical Address column; use separate frames
        // and expire earlier mouse history so the first click starts a pair.
        for (int i = 0; i < 24; ++i) f.assemblyFrame();
        CHECK(f.clickRow(kTarget + 0x40, false));
        CHECK(f.clickRow(kTarget + 0x40, false));
        CHECK(f.tab->mainView_ == 2 && f.tab->cursorVA_ == 0x200);
        f.tab->navBack();
        CHECK(f.tab->mainView_ == 0 && f.tab->cursorVA_ == kTarget + 0x40);
    }

    // Following the same operand twice must reveal it after a manual viewport
    // pan, even when Hex remembers exactly the same last-scroll VA.
    {
        Fixture f(path);
        constexpr uint64_t source = kTarget + 0x40;
        constexpr uint64_t target = 0x200;
        ImGui::ClosePopupsOverWindow(nullptr, false);
        ImGui::ClearActiveID();
        ImGuiIO& io = ImGui::GetIO();
        io.ClearInputKeys(); io.ClearInputMouse();
        frame([&] {
            f.select({source});
            CHECK(f.tab->acceptListingInstructionBoundary(f.ctx, source));
            CHECK(f.tab->followStaticInstruction(f.ctx, source));
        });
        float lineHeight = 0;
        const auto paintHex = [&] {
            frame([&] {
                ui::PushMono();
                lineHeight = ImGui::GetTextLineHeightWithSpacing();
                ui::PopMono();
                f.tab->renderHex(f.ctx);
            }, "Repeated FILE follow Hex", ImVec2(1000, 700));
        };
        paintHex(); paintHex(); paintHex();
        ImGuiWindow* hex = nullptr;
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->LastFrameActive == ImGui::GetFrameCount() &&
                std::strstr(window->Name, "Repeated FILE follow Hex/hex_")) hex = window;
        CHECK(hex != nullptr);
        if (hex) {
            const ImVec2 point = hex->InnerRect.GetCenter();
            io.AddMousePosEvent(point.x, point.y);
            paintHex(); paintHex();
            io.AddMouseWheelEvent(0, -20);
            paintHex(); paintHex(); paintHex();
            const float targetY = static_cast<float>(target / 16) * lineHeight;
            CHECK(hex->Scroll.y > targetY + lineHeight);
            CHECK(f.tab->hexCursorOff_ == target && f.tab->hexLastScrollValid_);
            CHECK(f.tab->hexLastScroll_ == target);

            f.tab->navigateToStaticView(ImageVA{source}, DocumentView::Assembly);
            CHECK(f.tab->hexLastScrollValid_); // unchanged cache would suppress the repeated reveal
            frame([&] { CHECK(f.tab->followStaticInstruction(f.ctx, source)); });
            CHECK(!f.tab->hexLastScrollValid_);
            paintHex(); paintHex(); paintHex();
            CHECK(f.tab->hexCursorOff_ == target);
            CHECK(hex->Scroll.y <= targetY && targetY + lineHeight <=
                  hex->Scroll.y + hex->InnerRect.GetHeight());
            const auto hexLocation = f.tab->navigation_->current();
            f.tab->navBack();
            CHECK(f.tab->mainView_ == 0 && f.tab->cursorVA_ == source);
            f.tab->navForward();
            CHECK(f.tab->mainView_ == 2 && f.tab->navigation_->current() == hexLocation);
        }
        io.ClearInputKeys(); io.ClearInputMouse();
        ImGui::ClearActiveID();
    }

    // Real Enter activation inside the complete workbench must be consumed by
    // the context menu. The destination is itself a branch to expose accidental
    // reuse of the same Enter event by the global listing handler.
    for (bool full : {true, false}) {
        Fixture f(path, full);
        constexpr uint64_t source = kTarget + 0x100;
        constexpr uint64_t destination = kTarget + 0x120;
        ImGui::ClosePopupsOverWindow(nullptr, false);
        ImGui::ClearActiveID();
        f.tab->navigateToStaticView(ImageVA{source}, DocumentView::Assembly);
        const auto paint = [&] { f.assemblyFrame(true); };
        paint(); paint(); paint();
        f.select({source, destination});
        CHECK(f.tab->acceptListingInstructionBoundary(f.ctx, source));
        CHECK(f.tab->acceptListingInstructionBoundary(f.ctx, destination));
        f.select({source});

        const auto openContext = [&] {
            paint(); paint();
            ImGuiTable* listing = nullptr;
            for (ImGuiWindow* window : GImGui->Windows) {
                if (window->LastFrameActive != ImGui::GetFrameCount() ||
                    !std::strstr(window->Name, "##active_analysis_view")) continue;
                ImGuiTable* candidate = ImGui::TableFindByID(window->GetID(full ? "asm_full" : "asm"));
                if (candidate && candidate->LastFrameActive == ImGui::GetFrameCount()) {
                    listing = candidate;
                    break;
                }
            }
            CHECK(listing != nullptr);
            if (!listing) return static_cast<ImGuiWindow*>(nullptr);
            const auto row = std::find_if(f.tab->asmFlow_.begin(), f.tab->asmFlow_.end(),
                [&](const auto& value) { return value.addr == source; });
            CHECK(row != f.tab->asmFlow_.end());
            if (row == f.tab->asmFlow_.end()) return static_cast<ImGuiWindow*>(nullptr);
            const auto& column = listing->Columns[2];
            ImGui::GetIO().AddMousePosEvent((column.WorkMinX + column.WorkMaxX) * 0.5f, row->y);
            paint();
            ImGui::GetIO().AddMouseButtonEvent(ImGuiMouseButton_Right, true); paint();
            ImGui::GetIO().AddMouseButtonEvent(ImGuiMouseButton_Right, false); paint();
            return GImGui->OpenPopupStack.empty() ? nullptr : GImGui->OpenPopupStack.back().Window;
        };
        const auto enterMenuItem = [&](ImGuiWindow* popup, const char* label) {
            CHECK(popup != nullptr);
            if (!popup) return;
            const ImGuiID id = popup->GetID(label);
            // Let the native popup finish appearing, then establish keyboard
            // ownership with real navigation. Assigning NavId immediately after
            // the mouse-open frame races ImGui's pending popup focus request.
            ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
            paint(); paint();
            ImGui::FocusWindow(popup);
            for (int step = 0; GImGui->NavId != id && step < 64; ++step) {
                ImGui::GetIO().AddKeyEvent(ImGuiKey_DownArrow, true); paint();
                ImGui::GetIO().AddKeyEvent(ImGuiKey_DownArrow, false); paint();
            }
            CHECK(GImGui->NavId == id);
            if (GImGui->NavId != id) {
                std::printf("[follow] %s mode=%s expected focus=%08X actual=%08X popup=%s\n",
                    label, full ? "full" : "window", id, GImGui->NavId, popup->Name);
                return;
            }
            ImGui::GetIO().AddKeyEvent(ImGuiKey_Enter, true); paint();
            ImGui::GetIO().AddKeyEvent(ImGuiKey_Enter, false); paint();
        };
        enterMenuItem(openContext(), "Follow target");
        CHECK(f.tab->cursorVA_ == destination && f.tab->mainView_ == 0);
        f.tab->navBack();
        CHECK(f.tab->cursorVA_ == source);
        // Even a non-navigation menu item that closes on Enter must not leak
        // the event through to the branch underneath the popup.
        enterMenuItem(openContext(), "Copy address");
        CHECK(f.tab->cursorVA_ == source && f.tab->mainView_ == 0);
        ImGui::ClosePopupsOverWindow(nullptr, false);
    }
}
