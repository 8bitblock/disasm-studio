#include "BinaryViewTab.h"
#include "../Core/InstructionExplanation.h"
#include "../Core/ValueAnnotation.h"
#include "../Core/DecompileOutputWriter.h"
#include "../Ui/Theme.h"
#include "../Ui/Fonts.h"
#include "../Ui/Widgets.h"
#include "../Ui/CodeText.h"
#include "imgui.h"

#include <algorithm>
#include <climits>
#include <cstdio>
#include <limits>

namespace ds {
namespace {
const DecompileValueInfo* findValue(const DecompResult& result, uint32_t id) {
    // Core allocates IDs densely; retain a safe fallback for external fixtures.
    if (id && id <= result.values.size() && result.values[id - 1].id == id)
        return &result.values[id - 1];
    for (const auto& value : result.values) if (value.id == id) return &value;
    return nullptr;
}
void addOrigin(std::vector<uint64_t>& addresses, const SourceOrigin& origin) {
    if (origin.valid) addresses.push_back(origin.va);
}
void uniqueAddresses(std::vector<uint64_t>& addresses) {
    std::sort(addresses.begin(), addresses.end());
    addresses.erase(std::unique(addresses.begin(), addresses.end()), addresses.end());
}
bool includesAddress(const std::vector<uint64_t>& addresses, uint64_t va) {
    return std::binary_search(addresses.begin(), addresses.end(), va);
}
bool lineHasAddress(const DecompResult& result, size_t line, uint64_t va) {
    if (line < result.lineOriginSets.size())
        for (const auto& origin : result.lineOriginSets[line])
            if (SourceOriginContains(origin, va)) return true;
    return line < result.lineOrigins.size() && SourceOriginContains(result.lineOrigins[line], va);
}
std::vector<uint64_t> lineAddresses(const DecompResult& result, size_t line) {
    std::vector<uint64_t> addresses;
    if (line < result.lineOriginSets.size())
        for (const auto& origin : result.lineOriginSets[line]) addOrigin(addresses, origin);
    if (addresses.empty() && line < result.lineOrigins.size()) addOrigin(addresses, result.lineOrigins[line]);
    uniqueAddresses(addresses);
    return addresses;
}
ImU32 tokenColor(DecompileTokenKind kind) {
    switch (kind) {
    case DecompileTokenKind::Keyword: return ImGui::GetColorU32(theme::col::accent());
    case DecompileTokenKind::Literal: return ImGui::GetColorU32(theme::col::stringText());
    case DecompileTokenKind::Comment: return ImGui::GetColorU32(theme::col::commentText());
    case DecompileTokenKind::Callee: return ImGui::GetColorU32(theme::col::call());
    case DecompileTokenKind::Label: return ImGui::GetColorU32(theme::col::warn());
    default: return ImGui::GetColorU32(ImGuiCol_Text);
    }
}
}

void BinaryViewTab::refreshDecompileBindings(AppContext& ctx, uint64_t functionVA) {
    if(!documentMatches(ctx)){retireStaticDecompilation();return;}
    const auto owner=staticDecompileOwner(ctx);
    const auto symbolStats=symbols_.stats();const auto projectRevision=ctx.projectRevision;
    const auto generation=staticDecompile_.generation();
    const bool ready=staticDecompile_.bindingsCurrent(owner,projectRevision,symbolStats.revision,functionVA);
    if(generation!=staticDecompile_.generation())retireStaticDecompileDisplay();
    if(ready)return;
    try {
    if(!staticDecompile_.admitBindings(ctx.staticProject().valueAnnotations,ctx.staticProject().typeRegistry)) {
        retireStaticDecompileDisplay();return;
    }
    auto bindings = std::make_shared<DecompileBindingContext>();
    bindings->annotations = ctx.staticProject().valueAnnotations;
    bindings->types = std::make_shared<const TypeRegistry>(ctx.staticProject().typeRegistry);
    std::string symbolPrototype;
    if (symbolContextValid_ && !symbolContextLive_) {
        SymbolRecord record;
        const auto state = symbols_.lookupAddress(functionVA, record, true);
        if (state == SymbolLookupState::Pending) ctx.wantContinuousRedraw = true;
        if (state == SymbolLookupState::Found) {
            // A newly available prototype changes parameter names even when no
            // scoped local records accompany it.
            uint64_t prototypeDigest = 1469598103934665603ull;
            for (const unsigned char byte : record.prototype) {
                prototypeDigest ^= byte;
                prototypeDigest *= 1099511628211ull;
            }
            symbolPrototype = std::move(record.prototype);
            bindings->revision = prototypeDigest;
            bindings->knownLocals = std::move(record.locals);
        }
    }
    const auto before=staticDecompile_.generation();
    if(!staticDecompile_.publishBindings(owner,projectRevision,symbolStats.revision,functionVA,std::move(bindings),std::move(symbolPrototype))) {
        if(staticDecompile_.state()!=StaticDecompileState::Overloaded)staticDecompile_.fail();
        retireStaticDecompileDisplay();return;
    }
    if(before!=staticDecompile_.generation())retireStaticDecompileDisplay();
    } catch(...) {staticDecompile_.fail();retireStaticDecompileDisplay();}
}

void BinaryViewTab::renderDecompileGuidedControls(AppContext& ctx) {
    ui::SameLineIfFits(100.0f * theme::UiScale());
    if (ImGui::Checkbox("Guided##decompile_guided", &ctx.decompilerGuided)) {
        ctx.workbenchPrefsDirty = true;
        if (ctx.decompilerGuided) evidenceInspectorCollapsed_ = false;
    }
    ui::ItemTooltip("Select a value or condition to see its meaning, origins and uses. Suggested names are never accepted automatically.");
    if (ctx.decompilerGuided) {
        ui::SameLineIfFits(130.0f * theme::UiScale());
        if (ImGui::SmallButton("Copy explained") && !decompText_.empty())
            ImGui::SetClipboardText(explainedDecompileText().c_str());
    }
}

std::string BinaryViewTab::explainedDecompileText() const {
    std::string result;
    const char* comment = pseudoLang_ == 1 ? "# " : "// ";
    for (size_t line = 0; line < decompLines_.size(); ++line) {
        result += decompLines_[line]; result += '\n';
        for (const auto& branch : decompDisplay_.branchExplanations) {
            if (!lineHasAddress(decompDisplay_, line, branch.branchVA)) continue;
            result += comment; result += "Instruction fact: "; result += branch.summary; result += '\n';
        }
    }
    for (const auto& value : decompDisplay_.values) {
        result += comment;
        result += value.analystNamed ? "Your label: " : value.knownNamed ? "Known name: " : "Value: ";
        result += value.displayName + " (" + value.storage.name + ", " +
                  std::to_string(value.storage.widthBits) + " bits)\n";
        if (!value.namingEvidence.empty()) {
            result += comment; result += "Naming evidence: ";
            result += value.namingEvidence; result += '\n';
        }
        if (!value.suggestedName.empty() && !value.analystNamed && !value.knownNamed) {
            result += comment; result += "Suggested name: " + value.suggestedName + " - " + value.suggestionReason + '\n';
        }
    }
    return result;
}

void BinaryViewTab::selectDecompileValue(AppContext& ctx, uint32_t valueId) {
    const auto* value = findValue(decompDisplay_, valueId);
    if (!value) return;
    decompSelectedValue_ = valueId;
    decompHighlightOrigins_.clear();
    for (const auto& origin : value->definitions) addOrigin(decompHighlightOrigins_, origin);
    for (const auto& origin : value->inputOrigins) addOrigin(decompHighlightOrigins_, origin);
    for (const auto& origin : value->uses) addOrigin(decompHighlightOrigins_, origin);
    uniqueAddresses(decompHighlightOrigins_);
    std::snprintf(decompValueNameDraft_.data(), decompValueNameDraft_.size(), "%s", value->displayName.c_str());
    decompValueNameStatus_.clear();
    evidenceInspectorCollapsed_ = false;
    (void)ctx;
}

bool BinaryViewTab::saveDecompileValueName(AppContext& ctx, uint32_t valueId, const std::string& name) {
    try {
    if (!documentMatches(ctx)) {
        decompValueNameStatus_ = "This value belongs to a different document. Return to its document before naming it.";
        return false;
    }
    if (!staticDecompile_.metadata().seen || staticDecompile_.metadata().owner != staticDecompileOwner(ctx)) {
        retireStaticDecompilation();
        decompValueNameStatus_ = "The document bytes or decoder changed. Refresh pseudocode before naming this value.";
        return false;
    }
    // Callers may pass a name owned by the current result. A metadata refresh
    // can retire that result, so copy the argument before checking freshness.
    const std::string requestedName = name;
    const uint64_t displayedSerial = decompDisplaySerial_;
    const uint64_t functionVA = decompVA_;
    if (decompValid_) refreshDecompileBindings(ctx, functionVA);
    const auto* value = findValue(decompDisplay_, valueId);
    if (displayedSerial != decompDisplaySerial_ || !decompValid_ || decompPending_ ||
        functionsDirty_ || patchRefresh_.pending() || !decompDisplay_.complete ||
        !value || !value->aliasEligible ||
        value->anchor.functionVA != functionVA || value->anchor.architecture != ctx.staticArch() ||
        !ValueAnnotationAnchorValid(value->anchor)) {
        decompValueNameStatus_ = "This value does not have an unambiguous, current naming scope.";
        return false;
    }
    if (!ctx.staticBinary().loaded() || ctx.staticBinary().isMappedImage() || !ctx.staticProject().hash) {
        decompValueNameStatus_ = "A saved FILE project is needed to retain a value name.";
        return false;
    }
    if (!requestedName.empty() && !ValueAnnotationNameValid(requestedName)) {
        decompValueNameStatus_ = "Use a non-reserved name with letters, digits and underscores, up to 64 characters.";
        return false;
    }
    if (!requestedName.empty()) for (const auto& other : decompDisplay_.values)
        if (other.id != valueId && other.displayName == requestedName) {
            decompValueNameStatus_ = "Another value in this function already uses that name."; return false;
        }
    const auto anchor = value->anchor;
    const auto ticket = ctx.staticDocumentEditTicket();
    auto prospective = ctx.staticProject().valueAnnotations;
    std::erase_if(prospective, [&](const auto& item) { return item.anchor == anchor; });
    if (!requestedName.empty()) prospective.push_back({anchor, requestedName});
    if (!ValidateValueAnnotations(prospective)) {
        decompValueNameStatus_ = "The value-name limit was reached or the annotation is invalid."; return false;
    }
    if (!requestedName.empty()) {
        // The renderer also protects identifiers that are not named values
        // (callees, fields and the function itself). Use that same application
        // path before accepting metadata, so a saved name cannot silently fail
        // to appear when the worker publishes the next result.
        DecompResult preview = decompDisplay_;
        ApplyDecompileValueAnnotations(preview, prospective);
        const bool applied = std::any_of(preview.values.begin(), preview.values.end(),
            [&](const auto& candidate) {
                return candidate.anchor == anchor && candidate.analystNamed &&
                       candidate.displayName == requestedName;
            });
        if (!applied) {
            decompValueNameStatus_ = "This name conflicts with another identifier or cannot be applied to this value.";
            return false;
        }
    }
    if (prospective == ctx.staticProject().valueAnnotations) {
        decompValueNameStatus_ = requestedName.empty() ? "No saved name to reset." : "Name already saved.";
        return true;
    }
    const auto result = ctx.editStaticAnalystMetadata(ticket,
        SetDocumentValueAnnotation{anchor, requestedName}, requestedName.empty() ? "reset value name" : "name value");
    if (!result.accepted()) { decompValueNameStatus_ = result.error; return false; }
    if (!result.applied()) {
        decompValueNameStatus_ = requestedName.empty() ? "No saved name to reset." : "Name already saved.";
        return true;
    }
    ctx.notifyDocumentProjectEdited();
    // Retiring the generation rejects any older worker publication, including
    // the same function at the same address. The next frame requests new names.
    retireStaticDecompilation();
    staticDecompile_.invalidateMetadataStamp();
    return true;
    } catch (const DecompileOutputRefusal& refusal) {
        try {
            decompValueNameStatus_ = refusal.status == DecompileOutputStatus::AllocationFailure
                ? "Insufficient memory to prepare the value name; the saved names were kept."
                : (refusal.status == DecompileOutputStatus::ModelLimit ||
                   refusal.status == DecompileOutputStatus::OutputLimit)
                    ? "The value-name preview exceeded analysis limits; the saved names were kept."
                    : "The value-name preview could not be prepared; the saved names were kept.";
        } catch (...) {}
        return false;
    } catch (const std::bad_alloc&) {
        try { decompValueNameStatus_ = "Insufficient memory to prepare the value name; the saved names were kept."; } catch (...) {}
        return false;
    }
}

bool BinaryViewTab::staticDecompileDisplayCurrent(AppContext& ctx) {
    if(!documentMatches(ctx)||staticDecompile_.owner()!=staticDecompileOwner(ctx)) {
        retireStaticDecompilation();return false;
    }
    if(decompProjected_&&decompProjected_->scope.generation!=staticDecompile_.generation()) {
        retireStaticDecompileDisplay();return false;
    }
    return decompValid_&&!decompPending_;
}

void BinaryViewTab::renderDecompileSource(AppContext& ctx, bool lineNumbers) {
    if(!staticDecompileDisplayCurrent(ctx))return;
    const float scale = theme::UiScale();
    const float rowHeight = ImGui::GetTextLineHeightWithSpacing();
    const bool fileCursorValid = cursorLive_ ? staticCursorValid_ : cursorValid_;
    const uint64_t fileCursor = cursorLive_ ? staticCursorVA_ : cursorVA_;
    if (decompScrollLine_ >= 0) {
        ImGui::SetScrollY((std::max)(0.0f, decompScrollLine_ * rowHeight - 3.0f * rowHeight));
        decompScrollLine_ = -1;
    }
    auto& consumed = lineNumbers ? decompSplitScrollConsumed_ : decompPseudoScrollConsumed_;
    const int sourceScrollLine = consumed != decompScrollGeneration_ ? decompSourceScrollLine() : -1;
    if (sourceScrollLine >= 0) {
        ImGui::SetScrollY((std::max)(0.0f, sourceScrollLine * rowHeight - 3.0f * rowHeight));
        consumed = decompScrollGeneration_;
    }
    // Keyboard selection follows actual lines and never runs the debuggee.
    if (ImGui::IsWindowFocused() && !ImGui::GetIO().WantTextInput && !decompLines_.empty()) {
        int delta = ImGui::IsKeyPressed(ImGuiKey_DownArrow) ? 1 : ImGui::IsKeyPressed(ImGuiKey_UpArrow) ? -1 : 0;
        if (delta) {
            decompSelectedLine_ = std::clamp(decompSelectedLine_ + delta, 0, static_cast<int>(decompLines_.size()) - 1);
            decompScrollLine_ = decompSelectedLine_;
            decompExplanationLine_ = decompSelectedLine_;
            decompSelectedValue_ = 0;
            decompHighlightOrigins_ = lineAddresses(decompDisplay_, static_cast<size_t>(decompSelectedLine_));
            const auto origin = static_cast<size_t>(decompSelectedLine_) < decompLineOrigins_.size()
                ? decompLineOrigins_[decompSelectedLine_] : SourceOrigin{};
            if (origin.valid) { gotoStatic(ctx, ds::ImageVA{origin.va}); decompScrollAssemblyVA_ = origin.va; decompScrollAssembly_ = true; }
        }
    }
    std::vector<uint64_t> hovered;
    SourceOrigin hoveredOrigin;
    ImGuiListClipper clip;
    clip.Begin(static_cast<int>(decompLines_.size()), rowHeight);
    while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
        const auto& line = decompLines_[i];
        const SourceOrigin origin = static_cast<size_t>(i) < decompLineOrigins_.size() ? decompLineOrigins_[i] : SourceOrigin{};
        const size_t begin = static_cast<size_t>(i) < decompLineTokenBegin_.size()
            ? (std::min)(decompLineTokenBegin_[i], decompDisplay_.tokenRanges.size()) : 0;
        const size_t end = static_cast<size_t>(i + 1) < decompLineTokenBegin_.size()
            ? (std::min)(decompLineTokenBegin_[i + 1], decompDisplay_.tokenRanges.size()) : begin;
        bool selectedValue = false;
        for (size_t t = begin; t < end; ++t)
            for (const auto& binding : decompDisplay_.tokenRanges[t].values)
                selectedValue |= decompSelectedValue_ != 0 && binding.valueId == decompSelectedValue_;
        bool linked = false;
        for (uint64_t address : decompHoverOrigins_) linked |= lineHasAddress(decompDisplay_, i, address);
        const bool current = fileCursorValid && lineHasAddress(decompDisplay_, i, fileCursor);
        ImGui::PushID(i);
        if (lineNumbers) { ImGui::TextColored(theme::col::muted(), "%4d", i + 1); ImGui::SameLine(0, 10.0f * scale); }
        const ImVec2 position = ImGui::GetCursorScreenPos();
        const float width = (std::max)(ImGui::GetContentRegionAvail().x, ImGui::CalcTextSize(line.c_str()).x + 5.0f);
        auto* draw = ImGui::GetWindowDrawList();
        if (selectedValue || linked) {
            ImVec4 color = theme::col::accent(); color.w = selectedValue ? 0.18f : 0.10f;
            draw->AddRectFilled(position, ImVec2(position.x + width, position.y + rowHeight), ImGui::GetColorU32(color));
        }
        const bool clicked = ImGui::Selectable("##source_line", current, ImGuiSelectableFlags_AllowDoubleClick,
                                               ImVec2(width, ImGui::GetTextLineHeight()));
        // Navigation hover is not a pointer hit: keyboard activation selects
        // the complete statement even if the mouse happens to share a token's x.
        const bool rowHovered = ImGui::IsItemHovered(ImGuiHoveredFlags_NoNavOverride);
        const bool mouseActivated = clicked &&
            (ImGui::IsMouseReleased(ImGuiMouseButton_Left) ||
             ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left));
        const DecompileTokenRange* hit = nullptr;
        size_t offset = 0;
        float x = position.x;
        for (size_t t = begin; t < end; ++t) {
            const auto& token = decompDisplay_.tokenRanges[t];
            const size_t col = token.column;
            if (col < offset || col > line.size() || token.byteLength > line.size() - col) continue;
            if (col > offset) {
                draw->AddText(ImVec2(x, position.y), ImGui::GetColorU32(ImGuiCol_Text), line.data() + offset, line.data() + col);
                x += ImGui::CalcTextSize(line.data() + offset, line.data() + col).x;
            }
            const float tokenWidth = ImGui::CalcTextSize(line.data() + col, line.data() + col + token.byteLength).x;
            if (rowHovered && ImGui::GetIO().MousePos.x >= x && ImGui::GetIO().MousePos.x < x + tokenWidth) hit = &token;
            bool bound = false;
            for (const auto& binding : token.values) bound |= binding.valueId == decompSelectedValue_ && decompSelectedValue_;
            if (bound) {
                ImVec4 color = theme::col::accent(); color.w = 0.3f;
                draw->AddRectFilled(ImVec2(x, position.y), ImVec2(x + tokenWidth, position.y + ImGui::GetTextLineHeight()), ImGui::GetColorU32(color));
            }
            draw->AddText(ImVec2(x, position.y), tokenColor(token.kind), line.data() + col, line.data() + col + token.byteLength);
            x += tokenWidth; offset = col + token.byteLength;
        }
        if (begin == end)
            ui::DrawCodeText(draw, position, decompText_, decompLineTextOffsets_[i], line.size(), decompSyntax_.spans);
        else if (offset < line.size())
            draw->AddText(ImVec2(x, position.y), ImGui::GetColorU32(ImGuiCol_Text), line.data() + offset, line.data() + line.size());
        if (rowHovered) {
            hoveredOrigin = origin;
            if (static_cast<size_t>(i) < decompDisplay_.lineOriginSets.size())
                for (const auto& source : decompDisplay_.lineOriginSets[i]) addOrigin(hovered, source);
            else addOrigin(hovered, origin);
            if (hit && hit->values.size() == 1 && ctx.decompilerGuided) {
                if (const auto* value = findValue(decompDisplay_, hit->values.front().valueId)) {
                    ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
                    ImGui::SetTooltip("%s: %s\n%s / %u bits\nSelect to see origins, changes and uses.",
                        value->analystNamed ? "Your label" : value->knownNamed ? "Known name" : "Value",
                        value->displayName.c_str(), value->storage.name.c_str(), value->storage.widthBits);
                }
            } else if (origin.valid) renderBehaviorTooltip(origin.va,
                origin.granularity == SourceOriginGranularity::Instruction);
        }
        if (clicked) {
            decompSelectedLine_ = i;
            decompExplanationLine_ = i;
            decompAssemblyPreviewVA_ = origin.va;
            decompAssemblyPreviewValid_ = origin.valid;
            if (mouseActivated && ctx.decompilerGuided && hit && hit->values.size() == 1)
                selectDecompileValue(ctx, hit->values.front().valueId);
            else { decompSelectedValue_ = 0; decompHighlightOrigins_ = lineAddresses(decompDisplay_, i); }
            if (origin.valid) { gotoStatic(ctx, ds::ImageVA{origin.va}); decompScrollAssemblyVA_ = origin.va; decompScrollAssembly_ = true; }
        }
        if (rowHovered && ImGui::IsMouseReleased(ImGuiMouseButton_Right)) {
            decompContextMenuSerial_ = decompDisplaySerial_;
            decompContextLine_ = i;
            decompContextTokenOffset_ = hit ? hit->byteOffset : SIZE_MAX;
            decompContextValue_ = hit && hit->values.size() == 1 ? hit->values.front().valueId : 0;
            ImGui::OpenPopup("##guided_source_actions");
        }
        if (ImGui::BeginPopup("##guided_source_actions")) {
            const bool currentContext = decompContextMenuSerial_ == decompDisplaySerial_ && decompContextLine_ == i;
            if (!currentContext) {
                ImGui::CloseCurrentPopup(); ImGui::EndPopup(); ImGui::PopID();
                continue;
            }
            const auto* contextValue = findValue(decompDisplay_, decompContextValue_);
            if (ImGui::MenuItem("Copy line")) ImGui::SetClipboardText(line.c_str());
            if (ImGui::MenuItem("Explain this statement")) decompExplanationLine_ = i;
            const bool nameValue = contextValue && ImGui::MenuItem("Name this value...", nullptr, false, contextValue->aliasEligible);
            const bool showEvidence = contextValue && ImGui::MenuItem("Show name evidence");
            if (nameValue || showEvidence) {
                ctx.decompilerGuided = true; ctx.workbenchPrefsDirty = true;
                selectDecompileValue(ctx, decompContextValue_);
                decompSelectedLine_ = i;
                decompExplanationLine_ = i;
                decompFocusValueName_ = nameValue;
            }
            if (contextValue && ImGui::MenuItem("Reset name", nullptr, false, contextValue->analystNamed && contextValue->aliasEligible)) {
                const uint32_t valueId = decompContextValue_;
                ImGui::CloseCurrentPopup(); ImGui::EndPopup(); ImGui::PopID(); clip.End();
                saveDecompileValueName(ctx, valueId, {});
                return; // Saving can replace every line/token/value referenced by this frame.
            }
            if (origin.valid && ImGui::MenuItem("Show in listing")) { mainView_ = 0; gotoStatic(ctx, ds::ImageVA{origin.va}); }
            for (const auto& callee : decompDisplay_.calleeLinks) {
                if (callee.byteOffset != decompContextTokenOffset_ || !callee.targetValid) continue;
                if (ImGui::MenuItem("Open called function")) gotoStatic(ctx, ds::ImageVA{callee.target});
            }
            const uint64_t menuSerial = decompDisplaySerial_;
            renderContextActionMenu(ctx, contextActionTarget(ctx, origin.va, false, origin.valid,
                origin.granularity == SourceOriginGranularity::Instruction));
            ImGui::EndPopup();
            if (menuSerial != decompDisplaySerial_) { ImGui::PopID(); clip.End(); return; }
        }
        ImGui::PopID();
    }
    uniqueAddresses(hovered);
    if (ImGui::IsWindowHovered()) {
        decompHoverOrigins_ = std::move(hovered);
        decompHoverOrigin_ = std::move(hoveredOrigin);
        decompHoverUpdatedFrame_ = ImGui::GetFrameCount();
    } else if (mainView_ != 6) {
        decompHoverOrigins_.clear();
        decompHoverOrigin_ = {};
    }
}

void BinaryViewTab::renderDecompileAssembly(AppContext& ctx) {
    if(!staticDecompileDisplayCurrent(ctx))return;
    const auto& instructions = decompDisplay_.instructions;
    if (instructions.empty()) { ImGui::TextDisabled("No decoded instructions in this analysis result."); return; }
    ImGui::TextDisabled("%zu analyzed instructions / FILE", instructions.size());
    ImGui::Separator();
    ui::PushMono();
    ImGui::BeginChild("##decasm", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
    const float rowHeight = ImGui::GetTextLineHeightWithSpacing();
    if (decompScrollValid_ && decompAsmScrollConsumed_ != decompScrollGeneration_) {
        decompScrollAssemblyVA_ = decompScrollVA_;
        decompScrollAssembly_ = true;
        decompAsmScrollConsumed_ = decompScrollGeneration_;
    }
    if (decompScrollAssembly_) {
        const auto it = std::lower_bound(instructions.begin(), instructions.end(), decompScrollAssemblyVA_,
            [](const auto& instruction, uint64_t address) { return instruction.address < address; });
        if (it != instructions.end()) ImGui::SetScrollY((std::max)(0.0f, static_cast<float>(it - instructions.begin()) * rowHeight - rowHeight * 3.0f));
        decompScrollAssembly_ = false;
    }
    ImGuiListClipper clip;
    clip.Begin(static_cast<int>(instructions.size()), rowHeight);
    std::vector<uint64_t> hovered;
    while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
        const Instruction& instruction = instructions[i];
        ImGui::PushID(i);
        const std::string explanation = ctx.decompilerGuided && static_cast<size_t>(i) < decompAssemblyExplanations_.size()
            ? decompAssemblyExplanations_[i] : std::string{};
        char address[32]; std::snprintf(address, sizeof(address), "%llX  ", static_cast<unsigned long long>(instruction.address));
        std::string text = address + InstructionText(instruction);
        if (auto note = comments_.find(instruction.address); note != comments_.end() && !note->second.empty()) text += "  ; " + note->second;
        if (!explanation.empty()) text += "  ; " + explanation;
        const bool current = (cursorLive_ ? staticCursorValid_ && staticCursorVA_ == instruction.address : cursorValid_ && cursorVA_ == instruction.address);
        const ImVec2 position = ImGui::GetCursorScreenPos();
        const float width = (std::max)(ImGui::GetContentRegionAvail().x, ImGui::CalcTextSize(text.c_str()).x);
        if (includesAddress(decompHighlightOrigins_, instruction.address) || includesAddress(decompHoverOrigins_, instruction.address) ||
            (decompSelectedValue_ == 0 && decompSelectedLine_ >= 0 && lineHasAddress(decompDisplay_, decompSelectedLine_, instruction.address)) ||
            SourceOriginContains(decompHoverOrigin_, instruction.address)) {
            ImVec4 color = theme::col::accent(); color.w = 0.18f;
            ImGui::GetWindowDrawList()->AddRectFilled(position, ImVec2(position.x + width, position.y + rowHeight), ImGui::GetColorU32(color));
        }
        if (ImGui::Selectable("##guided_asm_row", current, 0, ImVec2(width, ImGui::GetTextLineHeight()))) {
            gotoStatic(ctx, ds::ImageVA{instruction.address});
            // Clicking within the selected lifetime keeps its identity. A new
            // instruction outside it selects the mapped source statement.
            if (!includesAddress(decompHighlightOrigins_, instruction.address)) {
                decompSelectedValue_ = 0;
                decompHighlightOrigins_ = {instruction.address};
            }
            if (decompSelectedLine_ >= 0 && lineHasAddress(decompDisplay_, decompSelectedLine_, instruction.address))
                decompScrollLine_ = decompSelectedLine_;
            else {
                decompSelectedLine_ = -1;
                for (size_t line = 0; line < decompLines_.size(); ++line)
                    if (lineHasAddress(decompDisplay_, line, instruction.address)) {
                        decompSelectedLine_ = decompScrollLine_ = static_cast<int>(line); break;
                    }
            }
            decompExplanationLine_ = decompSelectedLine_;
        }
        if (ImGui::IsItemHovered()) {
            hovered.push_back(instruction.address);
            const auto authored = comments_.find(instruction.address);
            if ((authored != comments_.end() && !authored->second.empty()) || !explanation.empty()) {
                ImGui::BeginTooltip();
                ImGui::PushTextWrapPos(ImGui::GetFontSize() * 32.0f);
                if (authored != comments_.end() && !authored->second.empty())
                    ImGui::TextWrapped("Your comment: %s", authored->second.c_str());
                if (!explanation.empty()) ImGui::TextWrapped("%s", explanation.c_str());
                ImGui::PopTextWrapPos();
                ImGui::EndTooltip();
            }
        }
        if (ImGui::BeginPopupContextItem("##guided_asm_actions")) {
            if (ImGui::MenuItem("Copy instruction")) ImGui::SetClipboardText(InstructionText(instruction).c_str());
            if (ImGui::MenuItem("Copy explained instruction")) ImGui::SetClipboardText(text.c_str());
            const uint64_t menuSerial = decompDisplaySerial_;
            renderContextActionMenu(ctx, contextActionTarget(ctx, instruction.address, false));
            ImGui::EndPopup();
            if (menuSerial != decompDisplaySerial_) {
                ImGui::PopID(); clip.End(); ImGui::EndChild(); ui::PopMono(); return;
            }
        }
        ImGui::GetWindowDrawList()->AddText(position, ImGui::GetColorU32(ImGuiCol_Text), text.c_str());
        ImGui::PopID();
    }
    if (ImGui::IsWindowHovered()) {
        decompHoverOrigins_ = std::move(hovered);
        decompHoverOrigin_ = {};
        decompHoverUpdatedFrame_ = ImGui::GetFrameCount();
    }
    if (decompHoverUpdatedFrame_ != ImGui::GetFrameCount()) {
        decompHoverOrigins_.clear();
        decompHoverOrigin_ = {};
    }
    ImGui::EndChild();
    ui::PopMono();
}

void BinaryViewTab::renderDecompileGuidance(AppContext& ctx) {
    ImGui::SeparatorText("Guided decompiler");
    if(!staticDecompileDisplayCurrent(ctx)) {ImGui::TextWrapped("Waiting for current function analysis.");return;}
    if (decompValid_ && !decompPending_) refreshDecompileBindings(ctx, decompVA_);
    if (!decompValid_ || decompPending_ || functionsDirty_ || patchRefresh_.pending()) {
        ImGui::TextWrapped("Waiting for current function analysis."); return;
    }
    auto addressButton = [&](const char* label, uint64_t address) {
        char text[128]; std::snprintf(text, sizeof(text), "%s 0x%llX", label, static_cast<unsigned long long>(address));
        if (ImGui::SmallButton(text)) {
            gotoStatic(ctx, ds::ImageVA{address}); decompScrollAssemblyVA_ = address; decompScrollAssembly_ = true;
            if (decompSelectedLine_ >= 0 && lineHasAddress(decompDisplay_, decompSelectedLine_, address))
                decompScrollLine_ = decompSelectedLine_;
            else for (size_t line = 0; line < decompLines_.size(); ++line)
                if (lineHasAddress(decompDisplay_, line, address)) {
                    decompSelectedLine_ = decompScrollLine_ = static_cast<int>(line); break;
                }
        }
    };
    auto originList = [&](const char* id, const char* label, const std::vector<SourceOrigin>& origins) {
        if (origins.empty()) return;
        const float rowHeight = ImGui::GetTextLineHeightWithSpacing();
        const float height = rowHeight * static_cast<float>((std::min)(origins.size(), size_t{6}));
        ImGui::BeginChild(id, ImVec2(0, height), ImGuiChildFlags_None);
        ImGuiListClipper clip;
        clip.Begin(static_cast<int>((std::min)(origins.size(), static_cast<size_t>(INT_MAX))), rowHeight);
        while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
            ImGui::PushID(i);
            if (origins[i].valid) addressButton(label, origins[i].va);
            else ImGui::TextDisabled("Source location unavailable");
            ImGui::PopID();
        }
        ImGui::EndChild();
    };
    const auto* value = findValue(decompDisplay_, decompSelectedValue_);
    if (value) {
        const bool fileProject = ctx.staticBinary().loaded() && !ctx.staticBinary().isMappedImage() && ctx.staticProject().hash != 0;
        ImGui::TextColored(theme::col::accent(), "%s", value->displayName.c_str());
        ImGui::TextDisabled("%s", value->analystNamed ? "Your label" : value->knownNamed ? "Known name" : "Instruction fact");
        ImGui::TextWrapped("Meaning: %u-bit value carried in %s. A register update alone does not establish a saved memory change.",
                           value->storage.widthBits, value->storage.name.c_str());
        if (!value->typeName.empty()) ImGui::TextWrapped("Type: %s", value->typeName.c_str());
        if (ImGui::TreeNodeEx("Origin", ImGuiTreeNodeFlags_DefaultOpen)) {
            if (value->definitions.empty()) ImGui::TextWrapped("Incoming value; no definition inside this function.");
            originList("##guided_origins", "Defined at", value->definitions);
            if (!value->inputOrigins.empty()) {
                ImGui::TextDisabled("Inputs come from");
                originList("##guided_inputs", "Source at", value->inputOrigins);
            }
            if (!value->inputValues.empty()) {
                const float rowHeight = ImGui::GetTextLineHeightWithSpacing();
                ImGui::BeginChild("##guided_input_values", ImVec2(0, rowHeight *
                    static_cast<float>((std::min)(value->inputValues.size(), size_t{6}))), ImGuiChildFlags_None);
                ImGuiListClipper clip;
                clip.Begin(static_cast<int>((std::min)(value->inputValues.size(), static_cast<size_t>(INT_MAX))), rowHeight);
                while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                    const uint32_t inputId = value->inputValues[i];
                    const auto* input = findValue(decompDisplay_, inputId);
                    if (!input) { ImGui::Dummy(ImVec2(0, rowHeight)); continue; }
                    ImGui::PushID(static_cast<int>(inputId));
                    if (ImGui::SmallButton(("Inspect input: " + input->displayName).c_str()))
                        selectDecompileValue(ctx, inputId);
                    ImGui::PopID();
                }
                ImGui::EndChild();
            }
            ImGui::TreePop();
        }
        if (ImGui::TreeNodeEx("Changes", ImGuiTreeNodeFlags_DefaultOpen)) {
            if (!value->definitions.empty()) {
                const float rowHeight = ImGui::GetTextLineHeightWithSpacing();
                ImGui::BeginChild("##guided_changes", ImVec2(0, rowHeight * static_cast<float>((std::min)(value->definitions.size(), size_t{6})) + ImGui::GetStyle().ScrollbarSize),
                    ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
                ImGuiListClipper clip;
                clip.Begin(static_cast<int>((std::min)(value->definitions.size(), static_cast<size_t>(INT_MAX))), rowHeight);
                while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                    const auto& origin = value->definitions[i];
                    auto instruction = std::lower_bound(decompDisplay_.instructions.begin(), decompDisplay_.instructions.end(), origin.va,
                        [](const auto& item, uint64_t va) { return item.address < va; });
                    std::string explanation;
                    if (origin.valid && instruction != decompDisplay_.instructions.end() && instruction->address == origin.va)
                        explanation = ExplainInstruction(*instruction, ctx.staticArch());
                    ImGui::TextUnformatted(explanation.empty() ? "Instruction effect unavailable" : explanation.c_str());
                    if (!explanation.empty() && ImGui::IsItemHovered()) ImGui::SetTooltip("%s", explanation.c_str());
                }
                ImGui::EndChild();
            }
            ImGui::TreePop();
        }
        if (ImGui::TreeNodeEx("Uses", ImGuiTreeNodeFlags_DefaultOpen)) {
            if (value->uses.empty()) ImGui::TextWrapped("No proved uses in the retained analysis.");
            originList("##guided_uses", "Used at", value->uses);
            ImGui::TreePop();
        }
        ImGui::SeparatorText("Naming evidence");
        if (!value->namingEvidence.empty()) ImGui::TextWrapped("%s", value->namingEvidence.c_str());
        else ImGui::TextWrapped("The original source name is unknown. This label identifies a proved value lifetime.");
        if (!value->suggestedName.empty() && !value->analystNamed && !value->knownNamed) {
            ImGui::TextWrapped("Suggested name: %s", value->suggestedName.c_str());
            ImGui::TextWrapped("%s", value->suggestionReason.c_str());
            ImGui::BeginDisabled(!value->aliasEligible || !fileProject);
            const bool accept = ImGui::SmallButton("Use suggested name");
            ImGui::EndDisabled();
            if (accept) { saveDecompileValueName(ctx, value->id, value->suggestedName); return; }
        }
        ImGui::BeginDisabled(!value->aliasEligible || !fileProject);
        ImGui::TextUnformatted("Name");
        ImGui::SetNextItemWidth(-1);
        if (decompFocusValueName_) { ImGui::SetKeyboardFocusHere(); decompFocusValueName_ = false; }
        ImGui::InputText("##guided_name", decompValueNameDraft_.data(), decompValueNameDraft_.size());
        const bool save = ImGui::SmallButton("Save name");
        ui::SameLineIfFits(85.0f * theme::UiScale());
        const bool reset = ImGui::SmallButton("Reset name");
        ImGui::EndDisabled();
        if (save || reset) { saveDecompileValueName(ctx, value->id, reset ? std::string{} : std::string(decompValueNameDraft_.data())); return; }
        if (!value->aliasEligible) ImGui::TextWrapped("This value cannot be renamed because its source or uses are ambiguous.");
        else if (!fileProject) ImGui::TextWrapped("A saved FILE project is needed to retain a value name.");
        if (!decompValueNameStatus_.empty()) ImGui::TextWrapped("%s", decompValueNameStatus_.c_str());
        if (!value->uses.empty()) {
            auto nextUse = [&] {
                const uint64_t current = cursorLive_ ? staticCursorVA_ : cursorVA_;
                SourceOrigin first, next;
                for (const auto& use : value->uses) if (use.valid) {
                    if (!first.valid || use.va < first.va) first = use;
                    if (use.va > current && (!next.valid || use.va < next.va)) next = use;
                }
                return next.valid ? next : first;
            };
            if (ImGui::SmallButton("Next use")) {
                const auto use = nextUse();
                if (use.valid) {
                    gotoStatic(ctx, ds::ImageVA{use.va}); decompScrollAssemblyVA_ = use.va; decompScrollAssembly_ = true;
                    for (size_t line = 0; line < decompLines_.size(); ++line)
                        if (lineHasAddress(decompDisplay_, line, use.va)) {
                            decompSelectedLine_ = decompScrollLine_ = static_cast<int>(line); break;
                        }
                }
            }
        }
    } else if (decompSelectedLine_ >= 0) {
        bool condition = false;
        for (const auto& branch : decompDisplay_.branchExplanations) {
            if (!lineHasAddress(decompDisplay_, decompSelectedLine_, branch.branchVA)) continue;
            condition = true;
            ImGui::PushID(static_cast<int>(branch.branchVA ^ (branch.branchVA >> 32)));
            ImGui::TextDisabled("Instruction fact / static condition");
            ImGui::TextWrapped("%s", branch.summary.c_str());
            const auto instruction = std::lower_bound(decompDisplay_.instructions.begin(), decompDisplay_.instructions.end(), branch.branchVA,
                [](const auto& item, uint64_t va) { return item.address < va; });
            if (instruction != decompDisplay_.instructions.end() && instruction->address == branch.branchVA)
                ImGui::TextWrapped("Machine branch: %s", InstructionText(*instruction).c_str());
            if (!branch.resolved) ImGui::TextWrapped("The original comparison is unresolved; the flag condition is shown explicitly.");
            if (branch.producerValid) addressButton("Flags from", branch.producerVA);
            for (size_t i = 0; i < branch.contributingSources.size(); ++i) {
                const uint64_t source = branch.contributingSources[i];
                if (source == branch.branchVA || (branch.producerValid && source == branch.producerVA)) continue;
                ImGui::PushID(static_cast<int>(i));
                addressButton("Supporting instruction", source);
                ImGui::PopID();
            }
            addressButton("Branch at", branch.branchVA);
            if (branch.takenTargetValid) addressButton("Jump taken", branch.takenTarget);
            if (branch.fallthroughTargetValid) addressButton("Fallthrough", branch.fallthroughTarget);
            ImGui::PopID();
        }
        if (!condition) ImGui::TextWrapped("Select a value to see its origin and uses, or a condition to inspect both paths.");
    } else ImGui::TextWrapped("Select a value or condition in the pseudocode. Names such as health need symbols, confirmed types, or your own label.");

    const auto& savedNames = ctx.staticProject().valueAnnotations;
    if (decompInactiveCacheSerial_ != decompDisplaySerial_ || decompInactiveCacheProjectRevision_ != ctx.projectRevision) {
        std::vector<const DecompileValueInfo*> active;
        active.reserve(decompDisplay_.values.size());
        for (const auto& candidate : decompDisplay_.values)
            if (candidate.aliasEligible && candidate.analystNamed) active.push_back(&candidate);
        std::sort(active.begin(), active.end(), [](const auto* a, const auto* b) {
            return ValueAnnotationAnchorLess(a->anchor, b->anchor);
        });
        decompInactiveAnnotationIndices_.clear();
        for (size_t i = 0; i < savedNames.size(); ++i) {
            const auto& saved = savedNames[i];
            if (saved.anchor.functionVA != decompVA_) continue;
            const auto candidate = std::lower_bound(active.begin(), active.end(), saved.anchor,
                [](const auto* value, const auto& wanted) { return ValueAnnotationAnchorLess(value->anchor, wanted); });
            if (candidate == active.end() || !((*candidate)->anchor == saved.anchor) ||
                (*candidate)->displayName != saved.name) decompInactiveAnnotationIndices_.push_back(i);
        }
        decompInactiveCacheSerial_ = decompDisplaySerial_;
        decompInactiveCacheProjectRevision_ = ctx.projectRevision;
    }
    if (!decompInactiveAnnotationIndices_.empty() && ImGui::TreeNode("##inactive_values", "Inactive saved names (%zu)", decompInactiveAnnotationIndices_.size())) {
        ImGui::TextWrapped("These names were retained but could not be applied. A value may have changed, become ambiguous, or have a conflicting name.");
        const float rowHeight = ImGui::GetTextLineHeightWithSpacing();
        ImGui::BeginChild("##inactive_value_names", ImVec2(0, rowHeight * 6), ImGuiChildFlags_None,
                          ImGuiWindowFlags_HorizontalScrollbar);
        ImGuiListClipper clip;
        clip.Begin(static_cast<int>((std::min)(decompInactiveAnnotationIndices_.size(), static_cast<size_t>(INT_MAX))), rowHeight);
        while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
            const size_t index = decompInactiveAnnotationIndices_[i];
            if (index < savedNames.size()) ImGui::TextUnformatted(savedNames[index].name.c_str());
            else ImGui::TextDisabled("Saved name unavailable");
        }
        ImGui::EndChild();
        ImGui::TreePop();
    }
}
} // namespace ds
