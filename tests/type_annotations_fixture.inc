// Actual Types controls against isolated production objects. No process starts,
// real project files or target-memory writes are involved.
#include "ui_capture.h"
static void checkTypeAnnotationsWorkbench(const std::string& path) { ds::AnnotationUiFixtureAccess::checkTypeAnnotationsWorkbench(path); }

void ds::AnnotationUiFixtureAccess::checkTypeAnnotationsWorkbench(const std::string& path) {
    Fixture f(path);
    TypeDefinition scalar; scalar.id = 1; scalar.name = "uint32_t";
    TypeDefinition player; player.id = 2; player.name = "Player";
    player.kind = TypeKind::Structure; player.sizeBytes = 32;
    player.fields = {{1, "health", 1, 24}};
    TypeDefinition pointer; pointer.id = 3; pointer.name = "PlayerPtr";
    pointer.kind = TypeKind::Pointer; pointer.sizeBytes = 8; pointer.targetType = 2;
    TypeDefinition signature; signature.id = 4; signature.name = "UpdatePlayer";
    signature.kind = TypeKind::Function; signature.sizeBytes = 0;
    signature.callingConvention = "win64"; signature.returnType = 1;
    signature.parameters = {{2, "player", 3, 0}};
    auto registry = f.ctx.staticProject().typeRegistry;
    auto commitRegistry = [&] { CHECK(f.ctx.editStaticTypes(f.ctx.staticDocumentEditTicket(), ReplaceDocumentTypeMetadata{registry}, "authored types").applied()); };
    registry.types = {scalar, player, pointer, signature};
    CHECK(ValidateTypeRegistry(registry)); commitRegistry();
    f.tab->functions_ = {{0, "update_player", 16}, {256, "other_function", 16}};
    f.tab->functions_[0].chunks = {{0, 16}, {128, 16}};
    f.tab->funcIndexDirty_ = true;
    f.tab->setStaticCursor(ImageVA{128}); // distant owned chunk still binds exact entry zero
    std::string rendered;
    auto paint = [&] {
        frame([&] {
            ImGui::LogToBuffer();
            f.tab->renderTypeAnnotations(f.ctx);
            rendered = ImGui::GetCurrentContext()->LogBuffer.c_str();
            ImGui::LogFinish();
        }, "Type annotation controls", ImVec2(1100, 1500));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
        registry = f.ctx.staticProject().typeRegistry;
    };
    auto activate = [&](const char* label) {
        paint();
        auto* window = ImGui::FindWindowByName("Type annotation controls");
        CHECK(window != nullptr);
        if (window) { ImGui::FocusWindow(window); ImGui::ActivateItemByID(window->GetID(label)); }
        paint();
    };
    activate("Use selected FILE function");
    CHECK(f.tab->typeAnnotationFunctionValid_ && f.tab->typeAnnotationFunction_ == 0);
    CHECK(f.tab->typeAnnotationTargetValid(f.ctx));
    f.tab->typeSignatureId_ = 4;
    activate("Apply signature");
    CHECK(registry.functions.size() == 1 && registry.functions[0].address == 0 && registry.functions[0].typeId == 4);
    f.tab->typeVariableDraft_ = {0, TypeVariableKind::EntryRegister, "rdx", 0, 3, "other_player"};
    activate("Add variable annotation");
    CHECK(registry.variables.size() == 1 && registry.variables[0].name == "other_player");
    CHECK(f.tab->decompTypesSnapshot_ && f.tab->decompTypesSnapshot_->variables.size() == 1);
    const auto annotationGeneration = f.tab->staticDecompile_.generation();

    // Editing is transactional. Invalid width leaves the previous annotation;
    // a valid rename then updates that same binding without creating a duplicate.
    f.tab->typeVariableDraft_.registerName = "edx";
    activate("Save variable annotation");
    CHECK(registry.variables.size() == 1 && registry.variables[0].registerName == "rdx");
    CHECK(!f.tab->typeStatus_.empty());
    f.tab->typeVariableDraft_.registerName = "rdx";
    f.tab->typeVariableDraft_.name = "actor";
    activate("Save variable annotation");
    CHECK(registry.variables.size() == 1 && registry.variables[0].name == "actor");
    CHECK(f.tab->staticDecompile_.generation() != annotationGeneration &&
          f.tab->decompTypesSnapshot_->variables[0].name == "actor");
    // A concurrent metadata edit must not be overwritten by an older editor.
    if (!registry.variables.empty()) {
        registry.variables[0].name = "externally_renamed"; commitRegistry();
        f.tab->typeVariableDraft_.name = "stale_editor_name";
        activate("Save variable annotation");
        CHECK(registry.variables.size() == 1 && registry.variables[0].name == "externally_renamed");
        CHECK(f.tab->typeStatus_.find("original variable annotation changed") != std::string::npos);
        registry.variables[0].name = "actor"; commitRegistry();
    }
    activate("New variable");
    f.tab->typeVariableDraft_ = {0, TypeVariableKind::FrameRelative, "", -24, 1, "saved_health"};
    activate("Add variable annotation");
    CHECK(registry.variables.size() == 2);
    activate("New variable");
    f.tab->typeVariableDraft_ = {0, TypeVariableKind::StackRelative, "", 40, 1, "stack_value"};
    activate("Add variable annotation");
    CHECK(registry.variables.size() == 3);
    CHECK(rendered.find("Entry stack relative") != std::string::npos);

    char captureDirectory[2048]{};
    const DWORD captureLength = GetEnvironmentVariableA("DS_UI_CAPTURE_DIR", captureDirectory,
        static_cast<DWORD>(sizeof(captureDirectory)));
    if (captureLength && captureLength < sizeof(captureDirectory)) {
        const auto priorTheme = theme::CurrentTheme();
        const auto priorDraft = f.tab->typeVariableDraft_;
        const auto priorOriginal = f.tab->typeVariableOriginal_;
        if (!registry.variables.empty())
            f.tab->typeVariableDraft_ = f.tab->typeVariableOriginal_ = registry.variables.front();
        ImGui::ClearActiveID();
        ImGui::GetIO().ClearInputKeys(); ImGui::GetIO().ClearInputMouse();
        for (const auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light}) {
            theme::ApplyTheme(palette);
            for (bool compact : {true, false}) {
                const ImVec2 size = compact ? ImVec2(720, 780) : ImVec2(1100, 1000);
                for (int settle = 0; settle < 3; ++settle) frame([&] {
                    ImGui::TextUnformatted("Types / Function annotations");
                    ImGui::TextDisabled("Authored fixture: shared Player.health layout and three variable bindings");
                    ImGui::Separator();
                    f.tab->renderTypeAnnotations(f.ctx);
                }, "Types annotation capture", size);
                CHECK(GImGui->ErrorCountCurrentFrame == 0);
                const std::string filename = std::string("types-annotations-") + (compact ? "compact-" : "wide-") +
                    (palette == theme::ThemeId::Light ? "light.bmp" : "midnight.bmp");
                std::string error;
                const auto destination = std::filesystem::path(captureDirectory) / filename;
                const bool captured = ds::test::captureUiFrame(destination, &error);
                CHECK(captured);
                std::printf("Types UI capture: %s\n", captured ? destination.string().c_str() : error.c_str());
            }
        }
        theme::ApplyTheme(priorTheme);
        f.tab->typeVariableDraft_ = priorDraft;
        f.tab->typeVariableOriginal_ = priorOriginal;
    }

    // Save/reopen preserves exact identities, entry zero and signed stack slots.
    ProjectState reopened;
    CHECK(DeserializeProject(SerializeProject(f.ctx.staticProject()), reopened));
    CHECK(TypeRegistryDigest(reopened.typeRegistry) == TypeRegistryDigest(registry));
    CHECK(reopened.typeRegistry.variables.size() == 3 && reopened.typeRegistry.variables[1].offset == -24);

    // Open the real variable context menu with mouse input. A popup retained
    // from an older image must not remove metadata, even under forced keyboard
    // activation of its disabled action.
    ImRect variableRowBounds;
    frame([&] {
        f.tab->renderTypeAnnotations(f.ctx);
        variableRowBounds = GImGui->LastItemData.Rect;
    }, "Type annotation controls", ImVec2(1100, 1500));
    auto& input = ImGui::GetIO();
    input.AddMousePosEvent(variableRowBounds.GetCenter().x, variableRowBounds.GetCenter().y);
    paint();
    input.AddMouseButtonEvent(ImGuiMouseButton_Right, true); paint();
    input.AddMouseButtonEvent(ImGuiMouseButton_Right, false); paint();
    ImGuiWindow* variablePopup = GImGui->OpenPopupStack.empty() ? nullptr : GImGui->OpenPopupStack.back().Window;
    CHECK(variablePopup && variablePopup->Active);
    CHECK(f.tab->typeVariablePopupGeneration_ == f.ctx.staticImageGeneration());
    if (variablePopup && variablePopup->Active) {
        f.tab->typeVariablePopupGeneration_ ^= 1;
        ImGui::FocusWindow(variablePopup);
        ImGui::ActivateItemByID(variablePopup->GetID("Remove variable annotation"));
        paint();
        CHECK(registry.variables.size() == 3);
        CHECK(f.tab->typeVariablePopupGeneration_ != f.ctx.staticImageGeneration());
    }
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    input.ClearInputMouse(); input.ClearInputKeys();

    // The pinned FILE function does not follow an unrelated cursor or LIVE VA.
    f.tab->setStaticCursor(ImageVA{256});
    paint();
    CHECK(f.tab->typeAnnotationFunction_ == 0);
    const auto priorFrame = f.tab->frameSnap_;
    auto liveFrame = std::make_shared<DbgSnapshot>();
    liveFrame->pid = 1; liveFrame->sessionGeneration = 1; liveFrame->state = DbgState::Paused;
    f.tab->frameSnap_ = liveFrame.get();
    f.tab->setLiveCursor(RuntimeVA{256}, {1, 1});
    CHECK(f.tab->cursorLive_);
    activate("Use selected FILE function");
    CHECK(f.tab->typeAnnotationFunction_ == 0);
    f.tab->frameSnap_ = priorFrame;
    f.tab->setStaticCursor(ImageVA{64}); // unowned gap between chunks
    activate("Use selected FILE function");
    CHECK(f.tab->typeAnnotationFunction_ == 0);

    // An outstanding definition cannot be bypassed by applying a signature.
    f.tab->typeDraftDirty_ = true;
    f.tab->typeSignatureId_ = 0;
    activate("Remove signature");
    CHECK(registry.functions.size() == 1);
    f.tab->typeDraftDirty_ = false;
    ++f.tab->typeAnnotationGeneration_;
    activate("Remove signature");
    CHECK(registry.functions.size() == 1 && !f.tab->typeAnnotationTargetValid(f.ctx));
    f.tab->setStaticCursor(ImageVA{0});
    activate("Use selected FILE function");
    activate("Remove signature");
    CHECK(registry.functions.empty() && registry.variables.size() == 3);
    CHECK(registry.types.size() == 4);

    const auto owner = f.tab->documentId_;
    f.tab->documentId_ = DocumentId{owner.value + 1};
    CHECK(!f.tab->typeAnnotationTargetValid(f.ctx));
    f.tab->typeSignatureId_ = 4;
    activate("Apply signature");
    CHECK(registry.functions.empty());
    f.tab->documentId_ = owner;

    // Discovered ownership disappearing retires the application target even
    // though its old address remains backed and executable.
    f.tab->functions_.clear(); f.tab->funcIndexDirty_ = true;
    f.tab->typeSignatureId_ = 4;
    activate("Apply signature");
    CHECK(registry.functions.empty() && !f.tab->typeAnnotationTargetValid(f.ctx));
}
