#include "BinaryViewTab.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "imgui.h"
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace ds {
namespace {
bool editTypeText(const char* label, std::string& value) {
    char buffer[128]{};
    std::snprintf(buffer, sizeof(buffer), "%s", value.c_str());
    if (!ImGui::InputText(label, buffer, sizeof(buffer))) return false;
    value = buffer;
    return true;
}
bool chooseType(const char* label, TypeId& id, const TypeRegistry& registry, bool allowVoid) {
    const auto* selected = FindType(registry, id);
    const char* preview = selected ? selected->name.c_str() : id ? "Missing type" : allowVoid ? "void" : "Choose type";
    bool changed = false;
    if (ImGui::BeginCombo(label, preview)) {
        if (allowVoid && ImGui::Selectable("void", id == 0)) { id = 0; changed = true; }
        for (const auto& type : registry.types) {
            ImGui::PushID(static_cast<int>(type.id));
            if (ImGui::Selectable(type.name.c_str(), id == type.id)) { id = type.id; changed = true; }
            ImGui::PopID();
        }
        ImGui::EndCombo();
    }
    return changed;
}
bool chooseAnnotationType(const char* label, TypeId& id, const TypeRegistry& registry, bool signature) {
    const auto* selected = FindType(registry, id);
    bool changed = false;
    if (ImGui::BeginCombo(label, selected ? selected->name.c_str() : "Choose a defined type")) {
        for (const auto& type : registry.types) {
            if ((type.kind == TypeKind::Function) != signature) continue;
            ImGui::PushID(static_cast<int>(type.id));
            if (ImGui::Selectable(type.name.c_str(), id == type.id)) { id = type.id; changed = true; }
            ImGui::PopID();
        }
        ImGui::EndCombo();
    }
    return changed;
}
bool sameVariableLocation(const TypeVariableAnnotation& a, const TypeVariableAnnotation& b) {
    return a.functionAddress == b.functionAddress && a.kind == b.kind &&
        a.registerName == b.registerName && a.offset == b.offset;
}
bool backedExecutableAddress(const BinaryFile& binary, uint64_t address) {
    size_t available = 0;
    if (!binary.ptrFromVA(address, available) || !available) return false;
    for (const auto& section : binary.sections()) {
        uint64_t start = 0;
        const uint64_t size = section.virtualSize ? section.virtualSize : section.rawSize;
        if (CheckedAddressAdd(binary.imageBase(), section.virtualAddress, start) &&
            address >= start && address - start < size) return section.executable;
    }
    return false;
}
}

void BinaryViewTab::renderTypedLocation(AppContext& ctx, uint64_t va) {
    const auto& registry = ctx.staticProject().typeRegistry;
    const TypeApplication* candidate = nullptr;
    for (const auto& application : registry.applications)
        if (application.address <= va && (!candidate || application.address > candidate->address))
            candidate = &application;
    if (candidate) {
        const auto& application = *candidate;
        const auto* type = FindType(registry, application.typeId);
        if (!type || va - application.address >= type->sizeBytes) return;
        const uint64_t offset = va - application.address;
        ImGui::TextColored(theme::col::accent(), "%s : %s  +0x%llX", application.name.c_str(),
            type->name.c_str(), static_cast<unsigned long long>(offset));
        ui::SameLineIfFits(115.0f * theme::UiScale());
        ImGui::BeginDisabled(typeDraftDirty_);
        if (ImGui::SmallButton("Open definition") && !typeDraftDirty_ && !typeBindingDirty_ && documentMatches(ctx)) {
            if (openTypeDraft(ctx, type->id)) {
                focusTypesTab_ = lowerAdvancedMode_ = true;
                lowerDockCollapsed_ = false;
            }
        }
        ImGui::EndDisabled();
        ui::ItemTooltip("Open the shared definition. Save or discard an existing draft first.");
        const TypeField* match = nullptr;
        bool ambiguous = false;
        for (const auto& field : type->fields) {
            const auto* fieldType = FindType(registry, field.typeId);
            if (fieldType && offset >= field.offsetBytes && offset - field.offsetBytes < fieldType->sizeBytes) {
                if (match) ambiguous = true;
                match = &field;
            }
        }
        if (match && !ambiguous) {
            const auto* fieldType = FindType(registry, match->typeId);
            ImGui::TextDisabled("%s.%s  %s  field +0x%llX, byte +0x%llX",
                application.name.c_str(), match->name.c_str(), fieldType->name.c_str(),
                static_cast<unsigned long long>(match->offsetBytes),
                static_cast<unsigned long long>(offset - match->offsetBytes));
        } else if (ambiguous) ImGui::TextDisabled("Overlapping union members; no active member is inferred.");
        return;
    }
}

bool BinaryViewTab::saveTypeDraft(AppContext& ctx, bool persist, std::string& error) {
    if (typeBindingDirty_) {
        if (typeDraftDirty_) { error = "Save or discard the definition before saving its binding."; return false; }
        if (!ctx.commitTypeEdits(documentId_, typeDraftGeneration_, nullptr, &typeBindingDraft_, persist, error))
            return false;
        typeBindingDirty_ = false;
        ctx.setTypeDraftPending(documentId_, false);
        try { refreshTypeAnnotations(ctx, true); } catch (...) {}
        return true;
    }
    if (!typeDraftDirty_) return true;
    try {
        if (!ctx.commitTypeDefinition(typeDraftSource_, typeDraft_, persist, error)) return false;
    } catch (const std::exception& failure) { error = failure.what(); return false; }
    typeDraftDirty_ = false;
    // Optional refresh may allocate. It cannot reverse a committed definition
    // or make a successful durable close-save appear rejected to the host.
    typeGeneration_ = ~uint64_t{0};
    try { openTypeDraft(ctx, typeDraft_.id); refreshTypeAnnotations(ctx, true); } catch (...) {}
    return true;
}

bool BinaryViewTab::retryTypeDraft(AppContext& ctx, bool persist, std::string& error) {
    try {
        if (!ctx.retryTypeDraftSource(typeDraftSource_, error)) return false;
    } catch (const std::exception& failure) { error = failure.what(); return false; }
    return saveTypeDraft(ctx, persist, error);
}

bool BinaryViewTab::openTypeDraft(AppContext& ctx, TypeId type, bool create) {
    try {
        DocumentTypeDraftSource source;
        if (!ctx.captureTypeDraftSource(documentId_, type, source, typeStatus_)) return false;
        if (!source.original && !create) { typeStatus_ = "The selected definition no longer exists."; return false; }
        if (source.original && create) { typeStatus_ = "The new type identity was used elsewhere; create the definition again."; return false; }
        TypeDefinition draft;
        if (source.original) draft = *source.original;
        else { draft.id = type; draft.name = "type_" + std::to_string(type); }
        typeDraft_ = std::move(draft); typeDraftSource_ = std::move(source);
        typeDraftDirty_ = create; typeDraftGeneration_ = typeDraftSource_.ticket.imageGeneration;
        typeDraftImage_ = investigationImageSerial_; typeStatus_.clear();
        if (ctx.staticDocumentId() == documentId_) typeGeneration_ = ctx.staticTypeGeneration();
        ctx.setTypeDraftPending(documentId_, typeDraftDirty_);
        return true;
    } catch (const std::bad_alloc&) { typeStatus_ = "Insufficient memory to open the definition; the previous draft was kept."; return false; }
}

bool BinaryViewTab::syncTypeDraft(AppContext& ctx) {
    if (typeDraftDirty_ || typeBindingDirty_) return true;
    if (ctx.staticDocumentId() != documentId_) return false;
    const auto ticket = ctx.staticDocumentEditTicket();
    if (!typeDraft_.id) {
        typeDraftSource_ = {}; typeDraftSource_.ticket = ticket;
        typeGeneration_ = ctx.staticTypeGeneration(); return true;
    }
    if (ticket.imageGeneration != typeDraftSource_.ticket.imageGeneration ||
        ticket.imageRevision != typeDraftSource_.ticket.imageRevision || typeGeneration_ != ctx.staticTypeGeneration()) {
        if (!FindType(ctx.staticProject().typeRegistry, typeDraft_.id)) {
            typeDraft_ = {}; typeDraftSource_ = {}; typeGeneration_ = ctx.staticTypeGeneration(); return true;
        }
        return openTypeDraft(ctx, typeDraft_.id);
    }
    typeDraftSource_.ticket = ticket; return true;
}

bool BinaryViewTab::applyTypeCommand(AppContext& ctx, const DocumentEditTicket& ticket,
    const DocumentTypesCommand& command, const char* label) {
    DocumentEditResult result;
    try { result = ctx.editStaticTypes(ticket, command, label); }
    catch (const std::exception& failure) { typeStatus_ = failure.what(); return false; }
    if (!result.accepted()) { typeStatus_ = std::move(result.error); return false; }
    if (result.applied()) ctx.notifyDocumentProjectEdited();
    typeGeneration_ = ~uint64_t{0};
    try { syncTypeDraft(ctx); refreshTypeAnnotations(ctx, true); } catch (...) {}
    return true;
}

void BinaryViewTab::discardTypeDraft(AppContext& ctx) {
    typeDraft_ = {};
    typeDraftSource_ = {};
    typeDraftDirty_ = false;
    typeBindingDraft_ = {}; typeBindingDirty_ = false;
    typeStatus_.clear();
    ctx.setTypeDraftPending(documentId_, false);
}

bool BinaryViewTab::typeAnnotationTargetValid(AppContext& ctx) {
    if (!typeAnnotationFunctionValid_ || typeAnnotationGeneration_ != ctx.staticImageGeneration() ||
        !documentMatches(ctx) || !backedExecutableAddress(ctx.staticBinary(), typeAnnotationFunction_))
        return false;
    const auto* function = funcContaining(typeAnnotationFunction_);
    return function && function->address == typeAnnotationFunction_;
}

void BinaryViewTab::renderTypeAnnotations(AppContext& ctx) {
    if (!documentMatches(ctx)) {
        ImGui::TextDisabled("Activate this FILE document to edit its type annotations.");
        return;
    }
    auto& registry = ctx.staticProject().typeRegistry;
    const float scale = theme::UiScale();
    if (!ImGui::CollapsingHeader("Function signatures and variables", ImGuiTreeNodeFlags_DefaultOpen)) return;
    const auto* selectedFunction = cursorValid_ && !cursorLive_ ? funcContaining(cursorVA_) : nullptr;
    const bool canSelect = selectedFunction &&
        backedExecutableAddress(ctx.staticBinary(), selectedFunction->address);
    auto selectFunction = [&](uint64_t address) {
        typeAnnotationFunction_ = address;
        typeAnnotationFunctionValid_ = true;
        typeAnnotationGeneration_ = ctx.staticImageGeneration();
        typeSignatureId_ = 0;
        for (const auto& application : registry.functions)
            if (application.address == address) { typeSignatureId_ = application.typeId; break; }
        if (!typeSignatureId_ && !typeDraftDirty_ && typeDraft_.kind == TypeKind::Function)
            typeSignatureId_ = typeDraft_.id;
        typeVariableDraft_ = {};
        typeVariableDraft_.functionAddress = address;
        typeVariableDraft_.registerName = ctx.staticArch() == Arch::X64 ? "rcx" : "eax";
        if (!typeDraftDirty_ && typeDraft_.kind != TypeKind::Function)
            typeVariableDraft_.typeId = typeDraft_.id;
        typeVariableEditing_ = false;
        typeStatus_.clear();
    };
    ImGui::BeginDisabled(!canSelect || typeDraftDirty_);
    if (ImGui::Button("Use selected FILE function") && canSelect && !typeDraftDirty_)
        selectFunction(selectedFunction->address);
    ImGui::EndDisabled();
    ui::ItemTooltip("Pin the function owning the FILE cursor. This target stays fixed while you navigate; select another function explicitly to change it.");
    const bool validTarget = typeAnnotationTargetValid(ctx);
    if (typeAnnotationFunctionValid_) {
        const auto* function = validTarget ? funcContaining(typeAnnotationFunction_) : nullptr;
        ImGui::TextWrapped("FILE function: %s @ 0x%llX", function ? function->name.c_str() : "unavailable in the current image",
            static_cast<unsigned long long>(typeAnnotationFunction_));
        if (!validTarget) ImGui::TextColored(theme::col::warn(), "Select a backed FILE function before applying annotations.");
    } else ImGui::TextDisabled("Select a FILE instruction, then choose its function above.");

    ImGui::BeginDisabled(!validTarget || typeDraftDirty_);
    ImGui::SetNextItemWidth(std::min(270.0f * scale, ImGui::GetContentRegionAvail().x));
    chooseAnnotationType("Signature", typeSignatureId_, registry, true);
    const auto* signature = FindType(registry, typeSignatureId_);
    ImGui::BeginDisabled(!signature || signature->kind != TypeKind::Function);
    if (ImGui::Button("Apply signature") && validTarget && !typeDraftDirty_ &&
        signature && signature->kind == TypeKind::Function) {
        TypeRegistry proposed = registry;
        auto found = std::find_if(proposed.functions.begin(), proposed.functions.end(),
            [&](const auto& a) { return a.address == typeAnnotationFunction_; });
        const TypeFunctionApplication application{typeAnnotationFunction_, typeSignatureId_};
        if (found == proposed.functions.end()) proposed.functions.push_back(application);
        else *found = application;
        if (typeAnnotationTargetValid(ctx) && ValidateTypeRegistry(proposed, &typeStatus_) &&
            applyTypeCommand(ctx, ctx.staticDocumentEditTicket(),
                ReplaceDocumentTypeMetadata{std::move(proposed)}, "edit type annotations")) {
            refreshTypeAnnotations(ctx, true);
            typeStatus_ = ctx.staticBinary().isMappedImage() ?
                "Signature applied to this session. Captured live images do not have durable project files." :
                "Signature applied. Shared parameter and return types are used by supported FILE analysis.";
        }
    }
    ImGui::EndDisabled();
    ui::SameLineIfFits(135.0f * scale);
    const bool hasSignature = std::any_of(registry.functions.begin(), registry.functions.end(),
        [&](const auto& a) { return a.address == typeAnnotationFunction_; });
    ImGui::BeginDisabled(!hasSignature);
    if (ImGui::Button("Remove signature") && validTarget && !typeDraftDirty_ && hasSignature) {
        TypeRegistry proposed = registry;
        std::erase_if(proposed.functions, [&](const auto& a) { return a.address == typeAnnotationFunction_; });
        if (typeAnnotationTargetValid(ctx) && ValidateTypeRegistry(proposed, &typeStatus_) &&
            applyTypeCommand(ctx, ctx.staticDocumentEditTicket(),
                ReplaceDocumentTypeMetadata{std::move(proposed)}, "edit type annotations")) {
            refreshTypeAnnotations(ctx, true);
            typeSignatureId_ = 0;
            typeStatus_ = "Signature application removed. The shared definition remains available.";
        }
    }
    ImGui::EndDisabled();
    ImGui::TextWrapped("Create a Function definition above to author its return type, parameter names and parameter types. Automatic argument binding uses supported calling conventions.");
    ImGui::SeparatorText(typeVariableEditing_ ? "Edit variable annotation" : "Add variable annotation");
    ImGui::SetNextItemWidth(std::min(250.0f * scale, ImGui::GetContentRegionAvail().x));
    editTypeText("Variable name", typeVariableDraft_.name);
    ImGui::SetNextItemWidth(std::min(250.0f * scale, ImGui::GetContentRegionAvail().x));
    chooseAnnotationType("Variable type", typeVariableDraft_.typeId, registry, false);
    const char* kinds[] = {"Entry register", "Frame relative", "Entry stack relative"};
    int kind = static_cast<int>(typeVariableDraft_.kind);
    ImGui::SetNextItemWidth(std::min(250.0f * scale, ImGui::GetContentRegionAvail().x));
    if (ImGui::Combo("Location", &kind, kinds, 3)) {
        typeVariableDraft_.kind = static_cast<TypeVariableKind>(kind);
        typeVariableDraft_.offset = 0;
        typeVariableDraft_.registerName = kind == 0 ? (ctx.staticArch() == Arch::X64 ? "rcx" : "eax") : "";
    }
    ImGui::SetNextItemWidth(std::min(250.0f * scale, ImGui::GetContentRegionAvail().x));
    if (typeVariableDraft_.kind == TypeVariableKind::EntryRegister) {
        editTypeText("Register", typeVariableDraft_.registerName);
        ui::ItemTooltip("Lowercase x86/x64 general-purpose register at function entry, for example rcx or eax. Type width must match the register; pointers require a full machine-width register.");
        if (hasSignature) ImGui::TextWrapped("Applied signature parameters take precedence on the same entry register. Edit the shared signature to change a parameter's name or type.");
    } else {
        ImGui::InputScalar("Signed byte offset", ImGuiDataType_S64, &typeVariableDraft_.offset);
        ui::ItemTooltip(typeVariableDraft_.kind == TypeVariableKind::FrameRelative ?
            "Offset from an established RBP/EBP frame. Later changes to the frame register retire that evidence." :
            "Offset from RSP/ESP at function entry. Stack-pointer changes retire this evidence; this is not an offset from a later current stack pointer.");
    }
    ImGui::TextWrapped("x86/x64 variable bindings are analyst assertions. Propagation stops when register, stack or control-flow evidence becomes uncertain; ambiguous union members stay unresolved.");
    const auto* valueType = FindType(registry, typeVariableDraft_.typeId);
    ImGui::BeginDisabled(!valueType || valueType->kind == TypeKind::Function ||
        (ctx.staticArch() != Arch::X86 && ctx.staticArch() != Arch::X64));
    if (ImGui::Button(typeVariableEditing_ ? "Save variable annotation" : "Add variable annotation") &&
        validTarget && !typeDraftDirty_ && valueType && valueType->kind != TypeKind::Function &&
        (ctx.staticArch() == Arch::X86 || ctx.staticArch() == Arch::X64)) {
        TypeRegistry proposed = registry;
        bool sourceExists = true;
        if (typeVariableEditing_) {
            auto found = std::find_if(proposed.variables.begin(), proposed.variables.end(),
                [&](const auto& a) { return sameVariableLocation(a, typeVariableOriginal_); });
            sourceExists = found != proposed.variables.end() && found->typeId == typeVariableOriginal_.typeId &&
                found->name == typeVariableOriginal_.name;
            if (sourceExists) proposed.variables.erase(found);
        }
        typeVariableDraft_.functionAddress = typeAnnotationFunction_;
        proposed.variables.push_back(typeVariableDraft_);
        if (!sourceExists) typeStatus_ = "The original variable annotation changed. Select it again before editing.";
        else if (typeAnnotationTargetValid(ctx) && ValidateTypeRegistry(proposed, &typeStatus_) &&
            applyTypeCommand(ctx, ctx.staticDocumentEditTicket(),
                ReplaceDocumentTypeMetadata{std::move(proposed)}, "edit type annotations")) {
            refreshTypeAnnotations(ctx, true);
            typeVariableOriginal_ = typeVariableDraft_;
            typeVariableEditing_ = true;
            typeStatus_ = ctx.staticBinary().isMappedImage() ?
                "Variable annotation applied to this session. Captured live images do not have durable project files." :
                "Variable annotation applied. Supported FILE analysis uses the shared type definition.";
        }
    }
    ImGui::EndDisabled();
    ui::SameLineIfFits(115.0f * scale);
    if (ImGui::Button("New variable") && validTarget && !typeDraftDirty_) {
        typeVariableDraft_.name.clear();
        typeVariableEditing_ = false;
    }
    ImGui::EndDisabled();
    if (typeDraftDirty_) ImGui::TextDisabled("Save or discard the definition draft before applying annotations.");

    if (!registry.functions.empty() && ImGui::CollapsingHeader("Applied signatures")) {
        ImGuiListClipper clip; clip.Begin(static_cast<int>(registry.functions.size()));
        while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
            const auto& application = registry.functions[i];
            const auto* type = FindType(registry, application.typeId);
            char label[300]; std::snprintf(label, sizeof(label), "0x%llX : %s", static_cast<unsigned long long>(application.address),
                type ? type->name.c_str() : "Missing type");
            ImGui::PushID(i);
            ImGui::BeginDisabled(typeDraftDirty_);
            if (ImGui::Selectable(label) && !typeDraftDirty_) {
                selectFunction(application.address);
                navigateToStaticView(ImageVA{application.address}, DocumentView::Assembly);
            }
            ImGui::EndDisabled();
            ImGui::PopID();
        }
    }
    if (!registry.variables.empty() && ImGui::CollapsingHeader("Applied variables", ImGuiTreeNodeFlags_DefaultOpen)) {
        int remove = -1;
        ImGuiListClipper clip; clip.Begin(static_cast<int>(registry.variables.size()));
        while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
            const auto& application = registry.variables[i];
            const auto* type = FindType(registry, application.typeId);
            char location[160];
            if (application.kind == TypeVariableKind::EntryRegister)
                std::snprintf(location, sizeof(location), "entry %s", application.registerName.c_str());
            else std::snprintf(location, sizeof(location), "%s %+lld bytes",
                application.kind == TypeVariableKind::FrameRelative ? "frame" : "entry stack",
                static_cast<long long>(application.offset));
            char label[400];
            std::snprintf(label, sizeof(label), "%s : %s  |  fn 0x%llX  |  %s",
                application.name.c_str(), type ? type->name.c_str() : "Missing type",
                static_cast<unsigned long long>(application.functionAddress), location);
            ImGui::PushID(i);
            ImGui::BeginDisabled(typeDraftDirty_);
            if (ImGui::Selectable(label) && !typeDraftDirty_) {
                const auto saved = application;
                selectFunction(saved.functionAddress);
                typeVariableDraft_ = typeVariableOriginal_ = saved;
                typeVariableEditing_ = true;
                navigateToStaticView(ImageVA{saved.functionAddress}, DocumentView::Assembly);
            }
            if (ImGui::BeginPopupContextItem()) {
                if (ImGui::IsWindowAppearing()) typeVariablePopupGeneration_ = ctx.staticImageGeneration();
                const bool canRemove = !typeDraftDirty_ && documentMatches(ctx) &&
                    typeVariablePopupGeneration_ == ctx.staticImageGeneration();
                if (ImGui::MenuItem("Remove variable annotation", nullptr, false, canRemove) && canRemove) remove = i;
                ImGui::EndPopup();
            }
            ImGui::EndDisabled();
            ImGui::PopID();
        }
        if (remove >= 0 && !typeDraftDirty_ && documentMatches(ctx) &&
            typeVariablePopupGeneration_ == ctx.staticImageGeneration() && static_cast<size_t>(remove) < registry.variables.size()) {
            TypeRegistry proposed = registry;
            const auto removed = proposed.variables[remove];
            proposed.variables.erase(proposed.variables.begin() + remove);
            if (ValidateTypeRegistry(proposed, &typeStatus_) &&
                applyTypeCommand(ctx, ctx.staticDocumentEditTicket(),
                    ReplaceDocumentTypeMetadata{std::move(proposed)}, "edit type annotations")) {
                refreshTypeAnnotations(ctx, true);
                if (typeVariableEditing_ && sameVariableLocation(removed, typeVariableOriginal_)) typeVariableEditing_ = false;
                typeStatus_ = "Variable annotation removed.";
            }
        }
    }
}

void BinaryViewTab::renderTypeWorkbench(AppContext& ctx) {
    const bool focus = focusTypesTab_;
    if (!ImGui::BeginTabItem("Types", nullptr, focus ? ImGuiTabItemFlags_SetSelected : 0)) return;
    focusTypesTab_ = false;
    if (!documentMatches(ctx)) {
        ImGui::TextDisabled("Activate this FILE document to edit its type definitions.");
        ImGui::EndTabItem();
        return;
    }
    if (typeDraftImage_ != investigationImageSerial_) {
        // Decoder/analysis changes may retire presentation state in the same
        // document. Never discard an unsaved definition on that refresh edge.
        if (!typeDraftDirty_ && !typeBindingDirty_) {
            typeDraft_ = {}; typeStatus_.clear();
            typeApplicationName_[0] = 0;
            typeDraftGeneration_ = ctx.staticImageGeneration();
        }
        typeDraftImage_ = investigationImageSerial_;
    }
    if (!typeDraftDirty_ && !typeBindingDirty_) typeDraftGeneration_ = ctx.staticImageGeneration();
    const bool draftCurrent = syncTypeDraft(ctx);
    const auto& registry = ctx.staticProject().typeRegistry;
    const float scale = theme::UiScale();
    ImGui::BeginChild("##type_workbench", ImVec2(0, 0));
    renderGameKnowledge(ctx);
    ImGui::TextDisabled("FILE annotations  |  %zu types, %zu globals, %zu signatures, %zu variables, %zu bindings",
        registry.types.size(), registry.applications.size(), registry.functions.size(), registry.variables.size(), registry.bindings.size());
    if (ctx.staticBinary().isMappedImage())
        ImGui::TextWrapped("Captured live image: these type annotations belong to this session. Durable annotations require a disk-backed image.");
    const bool dirty = typeDraftDirty_ || typeBindingDirty_;
    ImGui::BeginDisabled(dirty || registry.types.size() >= kMaxTypeDefinitions);
    if (ImGui::Button("New type") && !dirty && registry.types.size() < kMaxTypeDefinitions) {
        const auto nextId = NextTypeId(registry);
        if (!nextId) {
            typeStatus_ = "No more type identities are available in this document.";
        } else {
            openTypeDraft(ctx, nextId, true);
        }
    }
    ImGui::EndDisabled();
    ui::ItemTooltip(dirty ? "Save or discard the current draft before opening another definition." : "Create a reusable definition with a stable identity.");
    ui::SameLineIfFits(130.0f * scale);
    ImGui::BeginDisabled(dirty);
    if (ImGui::Button("Add scalar types") && !dirty) {
        applyTypeCommand(ctx, ctx.staticDocumentEditTicket(), AddDocumentScalarTypes{}, "add scalar types");
    }
    ImGui::EndDisabled();
    ui::SameLineIfFits(220.0f * scale);
    ui::SearchBox("##type_filter", "Find a definition...", typeFilter_, sizeof(typeFilter_), std::min(240.0f * scale, ImGui::GetContentRegionAvail().x));

    // Native combo keeps the complete library reachable at short drawer heights.
    ImGui::SetNextItemWidth(-1);
    ImGui::BeginDisabled(dirty);
    if (ImGui::BeginCombo("##type_definition", typeDraft_.id ? typeDraft_.name.c_str() : "Select a definition")) {
        for (const auto& type : registry.types) {
            if (typeFilter_[0] && type.name.find(typeFilter_) == std::string::npos) continue;
            if (ImGui::Selectable(type.name.c_str(), type.id == typeDraft_.id)) {
                openTypeDraft(ctx, type.id);
            }
        }
        ImGui::EndCombo();
    }
    ImGui::EndDisabled();
    if (typeDraft_.id) {
        ImGui::BeginDisabled(!draftCurrent || typeBindingDirty_);
        ImGui::Separator();
        ImGui::SetNextItemWidth(240.0f * scale);
        typeDraftDirty_ |= editTypeText("Name", typeDraft_.name);
        ui::SameLineIfFits(210.0f * scale);
        ImGui::SetNextItemWidth(140.0f * scale);
        const char* kinds[] = {"Integer", "Float", "Pointer", "Array", "Structure", "Union", "Enum", "Function"};
        int kind = static_cast<int>(typeDraft_.kind);
        if (ImGui::Combo("Kind", &kind, kinds, 8)) {
            const auto id = typeDraft_.id; const auto name = typeDraft_.name;
            typeDraft_ = {}; typeDraft_.id = id; typeDraft_.name = name;
            typeDraft_.kind = static_cast<TypeKind>(kind);
            if (typeDraft_.kind == TypeKind::Function) typeDraft_.sizeBytes = 0;
            if (typeDraft_.kind == TypeKind::Array) typeDraft_.count = 1;
            if (typeDraft_.kind == TypeKind::Pointer) {
                const Arch arch = ctx.staticArch();
                typeDraft_.sizeBytes = arch == Arch::X64 || arch == Arch::ARM64 || arch == Arch::MIPS64 ||
                    arch == Arch::PPC64 || arch == Arch::RISCV64 ? 8 : 4;
            }
            typeDraftDirty_ = true;
        }
        if (typeDraft_.kind != TypeKind::Function) {
            ImGui::SetNextItemWidth(170.0f * scale);
            typeDraftDirty_ |= ImGui::InputScalar("Size (bytes)", ImGuiDataType_U64, &typeDraft_.sizeBytes);
        }
        if (typeDraft_.kind == TypeKind::Integer || typeDraft_.kind == TypeKind::Enum) {
            ui::SameLineIfFits(95.0f * scale);
            typeDraftDirty_ |= ImGui::Checkbox("Signed", &typeDraft_.signedValue);
        }
        if (typeDraft_.kind == TypeKind::Pointer || typeDraft_.kind == TypeKind::Array) {
            ImGui::SetNextItemWidth(230.0f * scale);
            typeDraftDirty_ |= chooseType("Element type", typeDraft_.targetType, registry, typeDraft_.kind == TypeKind::Pointer);
            if (typeDraft_.kind == TypeKind::Array) {
                ImGui::SetNextItemWidth(170.0f * scale);
                typeDraftDirty_ |= ImGui::InputScalar("Element count", ImGuiDataType_U64, &typeDraft_.count);
                if (const auto* element = FindType(registry, typeDraft_.targetType); element &&
                    typeDraft_.count && element->sizeBytes <= kMaxTypeSizeBytes / typeDraft_.count) {
                    const uint64_t size = element->sizeBytes * typeDraft_.count;
                    if (size != typeDraft_.sizeBytes) { typeDraft_.sizeBytes = size; typeDraftDirty_ = true; }
                }
            }
        }
        const bool function = typeDraft_.kind == TypeKind::Function;
        const bool aggregate = typeDraft_.kind == TypeKind::Structure || typeDraft_.kind == TypeKind::Union;
        if (function) {
            ImGui::SetNextItemWidth(230.0f * scale);
            typeDraftDirty_ |= chooseType("Return type", typeDraft_.returnType, registry, true);
            ImGui::SetNextItemWidth(230.0f * scale);
            typeDraftDirty_ |= editTypeText("Calling convention", typeDraft_.callingConvention);
        }
        if (aggregate || function) {
            auto& fields = function ? typeDraft_.parameters : typeDraft_.fields;
            ImGui::BeginDisabled(fields.size() >= kMaxTypeMembers);
            if (ImGui::SmallButton(function ? "Add parameter" : "Add field") && fields.size() < kMaxTypeMembers) {
                FieldId next = NextFieldId(registry);
                for (const auto& field : fields) next = std::max(next, field.id == UINT64_MAX ? 0 : field.id + 1);
                if (next) fields.push_back({next, (function ? "arg_" : "field_") + std::to_string(fields.size()), 0, 0});
                typeDraftDirty_ = true;
            }
            ImGui::EndDisabled();
            if (ui::BeginDataTable("##type_fields", 4, ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerH)) {
                ImGui::TableSetupColumn("Name"); ImGui::TableSetupColumn("Type");
                ImGui::TableSetupColumn(function ? "" : "Offset (bytes)");
                ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 40.0f * scale);
                ImGui::TableHeadersRow();
                int remove = -1;
                for (size_t i = 0; i < fields.size(); ++i) {
                    auto& field = fields[i];
                    ImGui::PushID(static_cast<int>(i)); ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0); ImGui::SetNextItemWidth(-1);
                    typeDraftDirty_ |= editTypeText("##field_name", field.name);
                    ImGui::TableSetColumnIndex(1); ImGui::SetNextItemWidth(-1);
                    typeDraftDirty_ |= chooseType("##field_type", field.typeId, registry, false);
                    ImGui::TableSetColumnIndex(2); ImGui::SetNextItemWidth(-1);
                    if (aggregate) typeDraftDirty_ |= ImGui::InputScalar("##field_offset", ImGuiDataType_U64, &field.offsetBytes);
                    ImGui::TableSetColumnIndex(3);
                    if (ImGui::SmallButton("x")) remove = static_cast<int>(i);
                    ImGui::PopID();
                }
                if (remove >= 0) { fields.erase(fields.begin() + remove); typeDraftDirty_ = true; }
                ui::EndDataTable();
            }
        }
        if (typeDraft_.kind == TypeKind::Enum) {
            ImGui::BeginDisabled(typeDraft_.enumValues.size() >= kMaxTypeMembers);
            if (ImGui::SmallButton("Add enum value") && typeDraft_.enumValues.size() < kMaxTypeMembers) {
                typeDraft_.enumValues.push_back({"value_" + std::to_string(typeDraft_.enumValues.size()), 0});
                typeDraftDirty_ = true;
            }
            ImGui::EndDisabled();
            int remove = -1;
            for (size_t i = 0; i < typeDraft_.enumValues.size(); ++i) {
                auto& value = typeDraft_.enumValues[i]; ImGui::PushID(static_cast<int>(i));
                ImGui::SetNextItemWidth(200.0f * scale); typeDraftDirty_ |= editTypeText("##enum_name", value.name);
                ui::SameLineIfFits(160.0f * scale); ImGui::SetNextItemWidth(150.0f * scale);
                typeDraftDirty_ |= ImGui::InputScalar("##enum_value", ImGuiDataType_S64, &value.value);
                ImGui::SameLine(); if (ImGui::SmallButton("x")) remove = static_cast<int>(i);
                ImGui::PopID();
            }
            if (remove >= 0) { typeDraft_.enumValues.erase(typeDraft_.enumValues.begin()+remove); typeDraftDirty_ = true; }
        }
        ImGui::BeginDisabled(!typeDraftDirty_);
        if (ui::AccentButton("Save definition", theme::col::accent())) {
            if (saveTypeDraft(ctx, false, typeStatus_))
                try { typeStatus_ = ctx.staticBinary().isMappedImage() ? "Definition applied to this session. Captured images have no durable project file." : "Definition saved. Applied locations use this definition immediately."; } catch (...) {}
        }
        ImGui::EndDisabled(); ImGui::SameLine();
        if (ImGui::Button("Discard draft")) {
            discardTypeDraft(ctx);
        }
        if (typeDraftDirty_) { ui::SameLineIfFits(130.0f * scale); ImGui::TextColored(theme::col::warn(), "Unsaved definition"); }
        if (typeDraftDirty_ && !typeStatus_.empty()) {
            if (ImGui::Button("Review and retry save")) {
                if (retryTypeDraft(ctx, false, typeStatus_)) try { typeStatus_ = "Definition saved."; } catch (...) {}
            }
            ui::ItemTooltip("Retry only when the document image and the original definition are unchanged. The complete current registry is checked again.");
        }
        ImGui::SeparatorText("Apply to FILE memory");
        ImGui::SetNextItemWidth(230.0f * scale);
        ImGui::InputTextWithHint("Global name", "e.g. player", typeApplicationName_, sizeof(typeApplicationName_));
        const bool canApply = !typeDraftDirty_ && FindType(registry, typeDraft_.id) &&
            typeDraft_.kind != TypeKind::Function && cursorValid_ && !cursorLive_;
        ImGui::BeginDisabled(!canApply);
        if (ImGui::Button("Apply at selected address") && canApply) {
            bool accepted = false;
            try {
                accepted = applyTypeCommand(ctx, typeDraftSource_.ticket,
                    ApplyDocumentType{ImageVA{cursorVA_}, typeDraft_.id, typeApplicationName_}, "apply type to FILE memory");
            } catch (const std::bad_alloc&) { typeStatus_ = "Insufficient memory to prepare the type application; previous values were kept."; }
            if (accepted) try { typeStatus_ = "Applied to FILE memory. Hex and Address Inspector share this definition."; } catch (...) {}
        }
        ImGui::EndDisabled();
        ui::ItemTooltip("Select a backed FILE address, save the definition, and enter a unique global name. This adds analyst metadata without changing bytes or code classification.");
        ImGui::EndDisabled();
        if (ImGui::CollapsingHeader("Function arguments, object roots and locals", ImGuiTreeNodeFlags_DefaultOpen)) {
            ImGui::TextWrapped("Bind a saved type to a function argument, an incoming register value, a stack slot, or a complete signature. A scoped register assertion applies immediately before its instruction and retires when the value is overwritten.");
            ImGui::PushTextWrapPos();
            ImGui::TextDisabled("Code names must avoid C/Python keywords. Historical keyword fields retain raw memory expressions.");
            ImGui::PopTextWrapPos();
            ImGui::BeginDisabled(typeDraftDirty_ || typeBindingDirty_ || cursorLive_ || !cursorValid_);
            if (ImGui::Button("New binding at selected function")) {
                const auto* selectedFunction = funcContaining(cursorVA_);
                typeBindingDraft_ = {};
                typeBindingDraft_.id = NextTypeBindingId(registry);
                typeBindingDraft_.functionVA = selectedFunction ? selectedFunction->address : cursorVA_;
                typeBindingDraft_.typeId = typeDraft_.id;
                typeBindingDraft_.kind = function ? TypeBindingKind::Signature : TypeBindingKind::Argument;
                typeBindingDraft_.name = function ? "signature" : "argument";
                typeBindingDraft_.location = function ? "signature" : "1";
                typeDraftGeneration_ = ctx.staticImageGeneration();
                typeBindingDirty_ = true;
            }
            ImGui::EndDisabled();
            if (typeBindingDraft_.id) {
                int bindingKind = static_cast<int>(typeBindingDraft_.kind);
                const char* kinds[] = {"Argument (1-based ABI index)", "Incoming register value", "Stack local (rbp:-16)", "Function signature"};
                if (ImGui::Combo("Binding kind", &bindingKind, kinds, 4)) {
                    typeBindingDraft_.kind = static_cast<TypeBindingKind>(bindingKind);
                    const bool x86 = ctx.staticArch() == Arch::X86;
                    typeBindingDraft_.location = bindingKind == 0 ? "1" : bindingKind == 1 ? (x86 ? "esi" : "rcx") : bindingKind == 2 ? (x86 ? "ebp:-4" : "rbp:-8") : "signature";
                    typeBindingDraft_.definitionValid = false; typeBindingDirty_ = true;
                }
                typeBindingDirty_ |= editTypeText("Value name", typeBindingDraft_.name);
                typeBindingDirty_ |= editTypeText("Storage", typeBindingDraft_.location);
                ui::ItemTooltip("Argument: 1, 2, ... in ABI order. Register: esi or rcx. Stack: ebp:-4 or rbp:-8 (decimal offset). A scoped register names its incoming value BEFORE the selected instruction, not the value assigned by it.");
                typeBindingDirty_ |= chooseType("Bound type", typeBindingDraft_.typeId, registry, false);
                typeBindingDirty_ |= ImGui::InputScalar("Function FILE VA", ImGuiDataType_U64, &typeBindingDraft_.functionVA, nullptr, nullptr, "%llX", ImGuiInputTextFlags_CharsHexadecimal);
                if (typeBindingDraft_.kind == TypeBindingKind::RegisterValue || typeBindingDraft_.kind == TypeBindingKind::StackLocal) {
                    typeBindingDirty_ |= ImGui::Checkbox("Scope to incoming value at instruction", &typeBindingDraft_.definitionValid);
                    if (typeBindingDraft_.definitionValid) {
                        typeBindingDirty_ |= ImGui::InputScalar("Instruction FILE VA", ImGuiDataType_U64, &typeBindingDraft_.definitionVA, nullptr, nullptr, "%llX", ImGuiInputTextFlags_CharsHexadecimal);
                        if (!cursorLive_ && cursorValid_ && ImGui::SmallButton("Use selected instruction")) { typeBindingDraft_.definitionVA = cursorVA_; typeBindingDirty_ = true; }
                    }
                }
                ImGui::BeginDisabled(!typeBindingDirty_ || typeDraftDirty_);
                if (ImGui::Button("Save binding")) {
                    if (saveTypeDraft(ctx, false, typeStatus_)) typeStatus_ = "Binding saved. Pseudocode and behavior facts use the same scoped identity.";
                }
                ImGui::EndDisabled(); ImGui::SameLine();
                if (ImGui::Button("Discard binding draft")) { typeBindingDraft_ = {}; typeBindingDirty_ = false; }
            }
            int remove = -1;
            for (size_t i = 0; i < registry.bindings.size(); ++i) {
                const auto& binding = registry.bindings[i];
                ImGui::PushID(static_cast<int>(binding.id));
                char label[256]; std::snprintf(label, sizeof(label), "%s  [%s]  function 0x%llX", binding.name.c_str(), binding.location.c_str(), static_cast<unsigned long long>(binding.functionVA));
                ImGui::BeginDisabled(typeBindingDirty_);
                if (ImGui::Selectable(label)) { typeBindingDraft_ = binding; typeBindingDirty_ = false; typeDraftGeneration_ = ctx.staticImageGeneration(); }
                if (ImGui::BeginPopupContextItem()) {
                    if (ImGui::MenuItem("Remove binding")) remove = static_cast<int>(i);
                    ImGui::EndPopup();
                }
                ImGui::EndDisabled(); ImGui::PopID();
            }
            if (remove >= 0) {
                TypeRegistry proposed = registry;
                proposed.bindings.erase(proposed.bindings.begin() + remove);
                if (applyTypeCommand(ctx, ctx.staticDocumentEditTicket(),
                        ReplaceDocumentTypeMetadata{std::move(proposed)}, "remove type binding"))
                    refreshTypeAnnotations(ctx, true);
            }
        }
    }
    renderTypeAnnotations(ctx);
    if (!typeStatus_.empty()) ImGui::TextWrapped("%s", typeStatus_.c_str());
    if (!registry.applications.empty() && ImGui::CollapsingHeader("Applied locations", ImGuiTreeNodeFlags_DefaultOpen)) {
        int removeApplication = -1;
        ImGuiListClipper clip; clip.Begin(static_cast<int>(registry.applications.size()));
        while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
            const auto& a = registry.applications[i]; const auto* type = FindType(registry, a.typeId);
            char label[300]; std::snprintf(label, sizeof(label), "%s : %s  @ 0x%llX", a.name.c_str(),
                type ? type->name.c_str() : "Missing type", static_cast<unsigned long long>(a.address));
            if (ImGui::Selectable(label)) navigateToStaticView(ds::ImageVA{a.address}, DocumentView::Hex);
            if (ImGui::BeginPopupContextItem()) {
                if (ImGui::IsWindowAppearing()) {
                    try { typeRemoval_ = a; typeRemovalTicket_ = ctx.staticDocumentEditTicket(); }
                    catch (const std::bad_alloc&) { typeRemoval_.reset(); }
                }
                if (ImGui::MenuItem("Remove type application")) removeApplication = i;
                ImGui::EndPopup();
            }
        }
        if (removeApplication >= 0) {
            try {
                if (typeRemoval_) applyTypeCommand(ctx, typeRemovalTicket_, RemoveDocumentTypeApplication{*typeRemoval_}, "remove type application");
                else typeStatus_ = "The type application could not be captured; reopen its menu.";
            } catch (const std::bad_alloc&) { typeStatus_ = "Insufficient memory to prepare type removal; previous values were kept."; }
            typeRemoval_.reset();
        }
    }
    ctx.setTypeDraftPending(documentId_, typeDraftDirty_ || typeBindingDirty_);
    ImGui::EndChild();
    ImGui::EndTabItem();
}
} // namespace ds
