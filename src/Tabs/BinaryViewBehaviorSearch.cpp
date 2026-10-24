#include "BinaryViewTab.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "../Ui/Fonts.h"
#include "imgui.h"
#include <algorithm>
#include <cstdio>

namespace ds {
bool BinaryViewTab::behaviorSearchCurrent(AppContext& ctx) const {
    if (!ctx.staticBinary().loaded() || functionsDirty_ || patchRefresh_.pending() ||
        behaviorSearch_.imageSerial != investigationImageSerial_ ||
        behaviorSearch_.imageRevision != ctx.staticBinary().imageRevision() ||
        behaviorSearch_.epoch != ctx.staticAnalysis().epoch() ||
        behaviorSearch_.decoder != ctx.staticDecoderConfig() ||
        behaviorSearch_.typeDigest != decompTypeDigest_) return false;
    if (behaviorSearch_.waiting) return true;
    const auto& cache = ctx.staticAnalysisCache();
    return behaviorSearch_.functionsGeneration == functionsGen_ &&
        cache.matches(ctx.staticBinary(), behaviorSearch_.epoch) &&
        cache.xrefs && cache.xrefs == behaviorSearch_.xrefs &&
        xrefIndexSig_ == xrefSig(ctx) &&
        (!cache.codeData || cache.xrefs->classificationScopeDigest == cache.codeData->scopeDigest);
}

void BinaryViewTab::requestBehaviorSearch(AppContext& ctx, bool openBest) {
    if (behaviorSearch_.cancellation) behaviorSearch_.cancellation->store(true, std::memory_order_release);
    const uint64_t nextId = behaviorSearch_.requestId + 1;
    behaviorSearch_ = {};
    behaviorSearch_.requestId = nextId ? nextId : 1;
    behaviorSearch_.query = behaviorGuideQuery_;
    behaviorSearch_.openBest = openBest;
    behaviorSearch_.imageSerial = investigationImageSerial_;
    behaviorSearch_.imageRevision = ctx.staticBinary().imageRevision();
    behaviorSearch_.epoch = ctx.staticAnalysis().epoch();
    behaviorSearch_.decoder = ctx.staticDecoderConfig();
    behaviorSearch_.typeDigest = decompTypeDigest_;
    if (NormalizeBehaviorSearchText(behaviorSearch_.query).size() < 2) {
        behaviorSearch_.status = "Enter at least two letters or digits."; return;
    }
    if (!ctx.staticBinary().loaded() || !ArchIsX86_32Or64(ctx.staticArch())) {
        behaviorSearch_.status = "Behavior tracing currently supports x86/x64 files. Strings and references remain available for other architectures.";
        return;
    }
    if (functionsDirty_ || patchRefresh_.pending()) {
        behaviorSearch_.status = "Code analysis is refreshing. Search again when it finishes."; return;
    }
    behaviorSearch_.cancellation = std::make_shared<std::atomic<bool>>(false);
    behaviorSearch_.waiting = true;
    behaviorSearch_.status = "Preparing strings, functions and references...";
    const auto& cache = ctx.staticAnalysisCache();
    const bool current = cache.matches(ctx.staticBinary(), behaviorSearch_.epoch);
    uint32_t needed = 0;
    if (!current || !cache.strings) needed |= K_Strings;
    if (!current || !cache.functions) needed |= K_Funcs | K_Xref;
    if (!current || !cache.xrefs || xrefIndexSig_ != xrefSig(ctx) ||
        (cache.codeData && cache.xrefs->classificationScopeDigest != cache.codeData->scopeDigest)) needed |= K_Xref;
    if (needed) {
        auto overrides = std::make_shared<ProjectAnalysisOverrides>(ctx.staticProject().analysisOverrides());
        ctx.staticAnalysis().requestImageAnalysis({
            .source = {.binary=&ctx.staticBinary(), .decoder=behaviorSearch_.decoder,
                .epoch=behaviorSearch_.epoch, .guessNames=guessNames_,
                .authority=std::move(overrides),
                .orderedPatchDigest=DigestOrderedPatches(ctx.staticProject().patches)},
            .passes=needed});
    }
    advanceBehaviorSearch(ctx);
}

void BinaryViewTab::advanceBehaviorSearch(AppContext& ctx) {
    if (!(behaviorSearch_.waiting || behaviorSearch_.pending || behaviorSearch_.result)) return;
    if (!behaviorSearchCurrent(ctx)) {
        if (behaviorSearch_.cancellation) behaviorSearch_.cancellation->store(true, std::memory_order_release);
        behaviorSearch_.waiting = behaviorSearch_.pending = behaviorSearch_.openBest = false;
        behaviorSearch_.result.reset(); behaviorSearch_.xrefs.reset(); behaviorSearch_.selected = -1;
        behaviorSearch_.status = "Results retired after the file, decoder, definitions or analysis changed. Search again to refresh.";
        return;
    }
    if (behaviorSearch_.waiting) {
        const auto& cache = ctx.staticAnalysisCache();
        if (cache.matches(ctx.staticBinary(), behaviorSearch_.epoch) && cache.strings && cache.functions && cache.xrefs &&
            xrefIndexSig_ == xrefSig(ctx) &&
            (!cache.codeData || cache.xrefs->classificationScopeDigest == cache.codeData->scopeDigest)) {
            auto request = std::make_shared<BehaviorSearchRequest>();
            request->requestId = behaviorSearch_.requestId;
            request->query = behaviorSearch_.query;
            request->cancellation = behaviorSearch_.cancellation;
            request->xrefs = cache.xrefs;
            behaviorSearch_.xrefs = cache.xrefs;
            behaviorSearch_.functionsGeneration = functionsGen_;
            behaviorSearch_.inputStringsTruncated = cache.stringsTruncated;
            behaviorSearch_.waiting = false; behaviorSearch_.pending = true;
            behaviorSearch_.idleFrames = 0;
            behaviorSearch_.status = "Following matching text to decoded changes and checks...";
            ctx.staticAnalysis().requestBehaviorSearch(&ctx.staticBinary(), behaviorSearch_.decoder,
                behaviorSearch_.epoch, std::move(request), cache.functions, cache.strings);
            return;
        }
    }
    const uint32_t work = behaviorSearch_.waiting ? (K_Strings | K_Funcs | K_Xref) : K_BehaviorSearch;
    if (ctx.staticAnalysis().pendingKinds() & work) behaviorSearch_.idleFrames = 0;
    else if ((behaviorSearch_.waiting || behaviorSearch_.pending) && ++behaviorSearch_.idleFrames > 2) {
        behaviorSearch_.waiting = behaviorSearch_.pending = behaviorSearch_.openBest = false;
        behaviorSearch_.status = "Analysis ended without a current result. Search again to retry.";
    }
}

void BinaryViewTab::adoptBehaviorSearchResult(AppContext& ctx, const AnalysisResult& result) {
    if (!(result.kinds & K_BehaviorSearch) || !behaviorSearch_.pending ||
        result.requestId != behaviorSearch_.requestId || result.epoch != behaviorSearch_.epoch ||
        !behaviorSearchCurrent(ctx)) return;
    behaviorSearch_.pending = false;
    behaviorSearch_.result = result.has<BehaviorSearchAnalysisOutput>()
        ? result.as<BehaviorSearchAnalysisOutput>().behaviorSearch : nullptr;
    behaviorSearch_.status = result.has<AnalysisFailure>() ? result.as<AnalysisFailure>().failure
        : behaviorSearch_.result ? behaviorSearch_.result->status
        : "No behavior result was produced. Search again to retry.";
    if (behaviorSearch_.openBest && behaviorGuideOpen_ && behaviorSearch_.result &&
        !behaviorSearch_.result->candidates.empty() &&
        NormalizeBehaviorSearchText(behaviorGuideQuery_) == NormalizeBehaviorSearchText(behaviorSearch_.query))
        openBehaviorCandidate(ctx, 0);
    behaviorSearch_.openBest = false;
}

bool BinaryViewTab::behaviorCandidateNavigable(AppContext& ctx, const BehaviorSearchCandidate& candidate) const {
    if (!candidate.instructionVAValid || !behaviorSearchCurrent(ctx)) return false;
    size_t available = 0;
    return ctx.staticBinary().ptrFromVA(candidate.instructionVA, available) && available != 0;
}

void BinaryViewTab::openBehaviorCandidate(AppContext& ctx, size_t index) {
    if (!behaviorSearch_.result || index >= behaviorSearch_.result->candidates.size()) return;
    const auto& candidate = behaviorSearch_.result->candidates[index];
    if (!behaviorCandidateNavigable(ctx, candidate)) return;
    behaviorSearch_.selected = static_cast<int>(index);
    // The explanatory slice remains available even if ordinary heuristic function
    // ownership does not cover this exact, independently decoded shared tail.
    openBehaviorPython(candidate.instructionVA);
}

const BehaviorSearchCandidate* BinaryViewTab::activeBehaviorCandidate(AppContext& ctx) {
    if (behaviorGuideOpen_ || !behaviorSearch_.result || behaviorSearch_.selected < 0 ||
        static_cast<size_t>(behaviorSearch_.selected) >= behaviorSearch_.result->candidates.size() ||
        !behaviorSearchCurrent(ctx)) return nullptr;
    const bool valid = cursorLive_ ? staticCursorValid_ : cursorValid_;
    const uint64_t va = cursorLive_ ? staticCursorVA_ : cursorVA_;
    if (!valid) return nullptr;
    const auto& candidate = behaviorSearch_.result->candidates[behaviorSearch_.selected];
    if (va == candidate.instructionVA) return &candidate;
    const auto* selectedOwner = funcContaining(va);
    const auto* candidateOwner = funcContaining(candidate.instructionVA);
    return selectedOwner && candidateOwner && selectedOwner->address == candidateOwner->address ? &candidate : nullptr;
}

void BinaryViewTab::renderBehaviorSearchResults(AppContext& ctx) {
    advanceBehaviorSearch(ctx);
    const float scale = theme::UiScale();
    if (!behaviorSearch_.status.empty()) ImGui::TextWrapped("%s", behaviorSearch_.status.c_str());
    if (behaviorSearch_.waiting || behaviorSearch_.pending) {
        if (ImGui::SmallButton("Cancel search")) {
            if (behaviorSearch_.cancellation) behaviorSearch_.cancellation->store(true, std::memory_order_release);
            behaviorSearch_.waiting = behaviorSearch_.pending = behaviorSearch_.openBest = false;
            behaviorSearch_.status = "Search cancelled. Press Search to try again.";
        }
        return;
    }
    const auto result = behaviorSearch_.result;
    if (!result || !behaviorSearchCurrent(ctx)) return;
    ImGui::TextDisabled("%zu matching strings / %zu verified references", result->matchedStrings, result->verifiedReferences);
    const char* filters[] = {"Changes first", "Adds", "Subtracts", "Sets", "Checks"};
    for (int i = 0; i < 5; ++i) {
        if (i) ui::SameLineIfFits(ImGui::CalcTextSize(filters[i]).x + 30 * scale);
        if (ImGui::RadioButton(filters[i], behaviorSearchFilter_ == i)) behaviorSearchFilter_ = i;
    }
    size_t shown = 0;
    if (ui::BeginDataTable("##behavior_actions", 3, ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
        ImVec2(0, (std::min)(300.0f * scale, ImGui::GetContentRegionAvail().y * 0.48f)))) {
        ImGui::TableSetupColumn("Operation / matching text", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Source", ImGuiTableColumnFlags_WidthFixed, 88 * scale);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 91 * scale);
        ImGui::TableSetupScrollFreeze(0, 1); ImGui::TableHeadersRow();
        std::vector<size_t> visible;
        for (size_t i = 0; i < result->candidates.size(); ++i) {
            const auto action = result->candidates[i].action;
            if (behaviorSearchFilter_ && static_cast<int>(action) + 1 != behaviorSearchFilter_) continue;
            visible.push_back(i);
        }
        shown = visible.size();
        const float height = ImGui::GetTextLineHeightWithSpacing() * 2 + 8 * scale;
        ImGuiListClipper clip; clip.Begin(static_cast<int>(visible.size()), height);
        while (clip.Step()) for (int row = clip.DisplayStart; row < clip.DisplayEnd; ++row) {
            const size_t i = visible[row]; const auto& candidate = result->candidates[i];
            ImGui::PushID(static_cast<int>(i));
            ImGui::TableNextRow(0, height); ImGui::TableSetColumnIndex(0);
            ImGui::TextUnformatted(BehaviorSearchCandidateName(candidate));
            ImGui::TextDisabled("%s", candidate.matchedText.c_str());
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", candidate.explanation.c_str());
            ImGui::TableSetColumnIndex(1);
            ImGui::Text("0x%llX", static_cast<unsigned long long>(candidate.instructionVA));
            ImGui::TableSetColumnIndex(2);
            const bool navigable = behaviorCandidateNavigable(ctx, candidate);
            ImGui::BeginDisabled(!navigable);
            if (ImGui::SmallButton("Open Python") && navigable) openBehaviorCandidate(ctx, i);
            ImGui::EndDisabled(); ImGui::PopID();
        }
        ui::EndDataTable();
    }
    if (!shown) ImGui::TextWrapped("No operation in this category was found in the inspected paths. Try another category or a more specific name.");
    ImGui::TextWrapped("Operations are decoded from the file. Matching text supplies context; it does not by itself prove the purpose of a value or that a path runs.");
    if (!result->complete || behaviorSearch_.inputStringsTruncated)
        ImGui::TextColored(theme::col::warn(), "Partial search");
    if (behaviorSearch_.inputStringsTruncated)
        ImGui::TextWrapped("The file's string scan reached its inventory limit. This search uses the retained strings; other matches may be omitted.");
    if (!result->limitations.empty() && ImGui::CollapsingHeader("Search coverage"))
        for (const auto& limitation : result->limitations) ImGui::TextWrapped("%s", limitation.c_str());
}

void BinaryViewTab::renderBehaviorSearchContext(AppContext& ctx) {
    const auto* candidate = activeBehaviorCandidate(ctx);
    if (!candidate) return;
    ImGui::PushTextWrapPos(0.0f);
    ImGui::TextColored(theme::col::accent(), "%s: %s", BehaviorSearchCandidateName(*candidate), candidate->matchedText.c_str());
    ImGui::PopTextWrapPos();
    ui::SameLineIfFits(ImGui::CalcTextSize("Back to results").x + ImGui::GetStyle().FramePadding.x * 2);
    if (ImGui::SmallButton("Back to results")) behaviorGuideOpen_ = true;
    if (!behaviorSearch_.result->complete || behaviorSearch_.inputStringsTruncated) {
        ui::SameLineIfFits(ImGui::CalcTextSize("Partial search / see Why this result?").x);
        ImGui::TextColored(theme::col::warn(), "Partial search / see Why this result?");
    }
    const bool namedWrite = candidate->evidenceKind == BehaviorSearchEvidenceKind::NamedRegistryWrite;
    if (namedWrite)
        ImGui::TextWrapped("The setting name reaches %s's value-name argument through the shown helper calls. This requests a saved-setting change; runtime success is unknown.", candidate->apiName.c_str());
    else
        ImGui::TextWrapped("%u-bit operation on a decoded path that uses this text. The text-to-value meaning is a candidate.",
            static_cast<unsigned>(candidate->widthBits));
    ImGui::TextDisabled("Python explanation / generated role names / exact FILE instruction");
    ui::PushMono();
    ImGui::TextWrapped("%s", candidate->pythonPreview.c_str());
    ui::PopMono();
    if (namedWrite)
        ImGui::TextWrapped("Names describe Windows API inputs at the selected call. A returned status of 0 means the setting was saved successfully.");
    else
        ImGui::TextWrapped("read_u%u reads a %u-bit unsigned value; write_u%u stores it. Names describe roles in the instructions.",
            static_cast<unsigned>(candidate->widthBits), static_cast<unsigned>(candidate->widthBits),
            static_cast<unsigned>(candidate->widthBits));
    if (ImGui::SmallButton("Show exact instruction")) navigateToStaticView(ImageVA{candidate->instructionVA}, DocumentView::Assembly);
    ImGui::SameLine();
    if (ImGui::SmallButton("Why this result?")) ImGui::OpenPopup("##behavior_evidence");
    if (ImGui::BeginPopup("##behavior_evidence")) {
        ImGui::PushTextWrapPos(ImGui::GetFontSize() * 48);
        ImGui::TextWrapped("%s", candidate->instruction.c_str());
        ImGui::TextWrapped("%s", candidate->explanation.c_str());
        ImGui::TextWrapped("%s Generated names describe instruction or API roles; they are not recovered source identifiers.",
            namedWrite ? "The exact setting-name pointer is traced into a documented write API." :
                "This is a reachable decoded operation associated with the matching text.");
        for (size_t i = 0; i < candidate->path.size(); ++i) {
            const auto& step = candidate->path[i];
            ImGui::PushID(static_cast<int>(i));
            char address[40]; std::snprintf(address, sizeof(address), "0x%llX", static_cast<unsigned long long>(step.va));
            if (ImGui::SmallButton(address)) navigateToStaticView(ImageVA{step.va}, DocumentView::Assembly);
            ImGui::SameLine(); ImGui::TextWrapped("%s", step.label.c_str()); ImGui::PopID();
        }
        if (const auto* owner = funcContaining(candidate->instructionVA); owner && owner->guessed)
            ImGui::TextWrapped("The enclosing function's guessed label is %s. Search uses the decoded operation and path instead of that label.", owner->name.c_str());
        if (behaviorSearch_.inputStringsTruncated)
            ImGui::TextWrapped("The file's string scan reached its inventory limit; other matches may be omitted.");
        for (const auto& limitation : behaviorSearch_.result->limitations)
            ImGui::TextWrapped("%s", limitation.c_str());
        ImGui::PopTextWrapPos(); ImGui::EndPopup();
    }
    ImGui::Separator();
}
} // namespace ds
