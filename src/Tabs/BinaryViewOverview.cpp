#include "BinaryViewTab.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "../Ui/PracticeInvestigations.h"
#include "imgui.h"

#include <algorithm>
#include <cstdio>

namespace ds {

void BinaryViewTab::renderOverview(AppContext& ctx) {
    const BinaryFile& binary = ctx.staticBinary();
    if (!binary.loaded()) return;
    const auto& cache = ctx.staticAnalysisCache();
    const uint64_t epoch = ctx.staticAnalysis().epoch();
    const bool current = cache.matches(binary, epoch);
    const auto functions = current ? cache.functions : nullptr;
    const auto strings = current ? cache.strings : nullptr;
    const auto xrefs = current ? cache.xrefs : nullptr;
    const auto codeData = current ? cache.codeData : nullptr;
    const auto triage = current ? cache.crackmeTriage : nullptr;
    if (overviewImageSerial_ != investigationImageSerial_ ||
        overviewImageRevision_ != binary.imageRevision() ||
        overviewEpoch_ != epoch || overviewFunctions_ != functions) {
        overview_ = BuildBinaryOverview(binary, functions.get(), ctx.staticArch());
        overviewImageSerial_ = investigationImageSerial_;
        overviewImageRevision_ = binary.imageRevision();
        overviewEpoch_ = epoch;
        overviewFunctions_ = functions;
    }

    const float scale = theme::UiScale();
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8 * scale, 5 * scale));
    ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(8 * scale, 4 * scale));
    ImGui::PushTextWrapPos(0.0f);
    const std::string& path = binary.path();
    const size_t slash = path.find_last_of("/\\");
    const char* name = slash == std::string::npos ? path.c_str() : path.c_str() + slash + 1;
    char imageDetail[192];
    std::snprintf(imageDetail, sizeof(imageDetail), "%s / %s / %s / %zu bytes",
        binary.formatName(), ArchName(ctx.staticArch()),
        binary.isMappedImage() ? "Memory snapshot" : "File image", binary.bytes().size());
    ui::PanelHeader(name, imageDetail);
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", path.c_str());
    ImGui::TextDisabled("%zu sections | %zu imports | %zu exports / symbols",
                        binary.sections().size(), binary.imports().size(), binary.exports().size());
    // Packing changes how everything below should be read, so it leads the page.
    const auto& packer = ctx.staticRuntimeMetadata().packer;
    const bool hasResidualProtector = std::any_of(
        packer.evidence.begin(), packer.evidence.end(),
        [](const PackerEvidence& ev) { return ev.code == "residual-protector-sections"; });
    if (packer.applicable && (packer.verdict != PackerVerdict::NotIndicated || !packer.families.empty())) {
        ImGui::TextColored(packer.verdict == PackerVerdict::Packed ? theme::col::warn() : theme::col::secondaryText(),
                           "Packing: %s", packer.summary.c_str());
        if (!packer.routeAdvice.empty())
            ImGui::TextWrapped("Suggested route (%s): %s", PackerRouteName(packer.route), packer.routeAdvice.c_str());
        if (!packer.oepHints.empty()) {
            const auto& hint = packer.oepHints.front();
            ImGui::TextWrapped("Static tail jump %s at 0x%llx -> 0x%llx (%s). Hypothesis: verify before dumping.",
                               hint.pattern.c_str(), static_cast<unsigned long long>(hint.sourceVA),
                               static_cast<unsigned long long>(hint.targetVA), hint.targetSection.c_str());
        }
        if (hasResidualProtector) {
            ImGui::TextColored(theme::col::warn(),
                "Static-recovered protector artifact: the entry was moved past the outer stub, so protector-wrapped imports remain uninitialized on disk. For live debugging, launch the original packed executable with Byte-Clean Hide Debugger, or use Passive Process Dump.");
            const DbgSnapshot resSnap = ctx.frameDebugSnapshot ? *ctx.frameDebugSnapshot : ctx.debug.snapshot();
            const std::string origPacked = ctx.findOriginalPackedExecutable();
            if (!resSnap.attached() && !origPacked.empty()) {
                if (ImGui::SmallButton("Hide & Debug Original Packed EXE")) {
                    const auto cur = ctx.debug.antiDebugPolicy();
                    if (!cur.enabled() || cur.requiresNtdllHooks())
                        (void)ctx.debug.setAntiDebugPolicy(RecommendedAntiDebugPolicy());
                    std::string err;
                    if (ctx.launchAndDebug(err)) runErr_.clear();
                    else runErr_ = "Launch failed: " + err;
                }
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip("Launch %s with Byte-Clean Hide Debugger instead of this non-runnable static artifact.", origPacked.c_str());
            }
        }
        const DbgSnapshot fallbackSnap = ctx.frameDebugSnapshot ? DbgSnapshot{} : ctx.debug.snapshot();
        const DbgSnapshot& dbgSnap = ctx.frameDebugSnapshot ? *ctx.frameDebugSnapshot : fallbackSnap;
        const bool canStaticUnpack = !binary.isMappedImage() &&
            (binary.format() == BinFormat::PE32 || binary.format() == BinFormat::PE32Plus);
        if (packer.verdict == PackerVerdict::Packed && canStaticUnpack) {
            const std::string savedUnpacked = ctx.findSavedUnpackedCreation();
            if (!savedUnpacked.empty()) {
                ImGui::TextColored(theme::col::good(),
                    "Saved unpacked creation found: %s", savedUnpacked.c_str());
                if (ImGui::SmallButton("Open Saved Unpacked Creation")) {
                    (void)ctx.loadBinaryPath(savedUnpacked);
                }
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip("Reopen your previously unpacked binary and its persisted discoveries/patches immediately without unpacking again.");
            }
            auto packWrap = [&](const char* label) {
                const float w = ImGui::CalcTextSize(label).x + ImGui::GetStyle().FramePadding.x * 2;
                ui::SameLineIfFits(w);
            };
            if (ImGui::SmallButton("Auto Unpack...")) ctx.requestedAutoUnpack = true;
            if (!dbgSnap.attached() && ctx.binaryLaunchable()) {
                packWrap("Hide Debugger & Run");
                if (ImGui::SmallButton("Hide Debugger & Run")) {
                    const auto cur = ctx.debug.antiDebugPolicy();
                    if (!cur.enabled() || cur.requiresNtdllHooks())
                        (void)ctx.debug.setAntiDebugPolicy(RecommendedAntiDebugPolicy());
                    std::string err;
                    if (ctx.launchAndDebug(err, /*breakAtEntry=*/false, /*runAsInvoker=*/false, /*runFreely=*/true))
                        runErr_.clear();
                    else
                        runErr_ = "Launch failed: " + err;
                }
            }
            if (ctx.binaryLaunchable()) {
                packWrap("Adaptive Unpack...");
                if (ImGui::SmallButton("Adaptive Unpack...")) ctx.requestedAdaptiveUnpack = true;
            }
            packWrap("Passive Process Dump...");
            if (ImGui::SmallButton("Passive Process Dump...")) ctx.requestedPassiveDump = true;
            if (dbgSnap.attached() && !dbgSnap.modules.empty() && !ctx.documentCommandPending()) {
                packWrap("Open Live Module");
                if (ImGui::SmallButton("Open Live Module")) {
                    (void)ctx.loadLiveModule({dbgSnap.pid, dbgSnap.sessionGeneration},
                                             dbgSnap.modules.front());
                }
            }
        }
        ImGui::TextDisabled("Packer indicators are scored static hypotheses, not proof; Binary Tech lists the evidence.");
    } else if (packer.applicable) {
        ImGui::TextColored(theme::col::good(), "Packing: %s", packer.summary.c_str());
    }

    auto sideAction = [&](int which) {
        sideAdvancedMode_ = false;
        overviewSideRequest_ = which;
    };
    auto importsAction = [&] {
        lowerAdvancedMode_ = false;
        lowerDockCollapsed_ = false;
        overviewImportsRequest_ = true;
    };
    auto wrapButton = [&](const char* label) {
        const float width = ImGui::CalcTextSize(label).x + ImGui::GetStyle().FramePadding.x * 2;
        ui::SameLineIfFits(width);
    };
    if (ImGui::Button("Browse functions")) sideAction(1);
    wrapButton("Find strings");
    if (ImGui::Button("Find strings")) sideAction(2);
    wrapButton("Inspect imports");
    if (ImGui::Button("Inspect imports")) importsAction();
    wrapButton("Bookmarks");
    if (ImGui::Button("Bookmarks")) sideAction(3);
    wrapButton("Startup Prerequisites");
    if (ImGui::Button("Startup Prerequisites")) {
        prerequisitesOpen_ = true;
        behaviorGuideOpen_ = false;
    }
    const bool canRepackOverview = !binary.isMappedImage() &&
        (binary.format() == BinFormat::PE32 || binary.format() == BinFormat::PE32Plus);
    if (canRepackOverview) {
        wrapButton("Repack & Test...");
        if (ImGui::Button("Repack & Test...")) ctx.requestedRepackPopup = true;
    }
    {
        const StartupRequirementsReport& reqs = ensureStartupRequirements(ctx);
        const auto& meta = ctx.staticRuntimeMetadata();
        if (reqs.applicable && (!reqs.requirements.empty() || meta.unpackProvenance.present || meta.repackProvenance.present)) {
            ImGui::TextDisabled("Startup checks: %s", reqs.summary.c_str());
            if (meta.unpackProvenance.present)
                ImGui::TextColored(theme::col::good(), "Unpacked from: %s", meta.unpackProvenance.sourcePath.c_str());
            if (meta.repackProvenance.present) {
                ImGui::TextColored(meta.repackProvenance.warnings.empty() ? theme::col::accent() : theme::col::warn(),
                                   "Repacked from: %s (%zu patched byte(s), round-trip %s, %zu warning(s))",
                                   meta.repackProvenance.parentUnpackedPath.c_str(),
                                   meta.repackProvenance.appliedPatchBytes,
                                   meta.repackProvenance.roundTripVerified ? "verified" : "unverified",
                                   meta.repackProvenance.warnings.size());
                for (const auto& w : meta.repackProvenance.warnings)
                    ImGui::TextColored(theme::col::warn(), "  ! %s", w.c_str());
            }
        }
    }
    ImGui::TextDisabled("Ctrl+K searches across the investigation. X on an instruction opens references.");

    if (ImGui::CollapsingHeader("Choose an investigation goal", ImGuiTreeNodeFlags_DefaultOpen)) {
        ImGui::PushID("investigation_goals");
        if (ImGui::Button("Find code behind a message")) sideAction(2);
        ImGui::TextWrapped("Search FILE Strings for the visible message, then right-click a match and Find references. Inspect each use; a text match alone does not identify the behavior. Trace related value changes can follow candidate stores.");
        const Func* selected = staticCursorValid_ && !functionsDirty_ ? funcContaining(staticCursorVA_) : nullptr;
        const bool canUnderstand = selected && ArchSupportsDecompiler(ctx.staticArch());
        ImGui::BeginDisabled(!canUnderstand);
        if (ImGui::Button("Understand this function") && canUnderstand) {
            navigateToStaticView(ImageVA{selected->address}, DocumentView::Pseudocode);
        }
        ImGui::EndDisabled();
        if (!canUnderstand) ImGui::TextDisabled("Select an analyzed function on an architecture with decompiler support.");
        if (selected) {
            wrapButton("Ask Cortex about this function");
            if (ImGui::Button("Ask Cortex about this function")) {
                CortexQuestionContext question;
                question.scope = CortexScope::Function;
                question.address = selected->address; question.hasAddress = true;
                question.functionAddress = selected->address; question.hasFunction = true;
                ctx.askCortex(std::move(question), "Explain this function");
            }
        }
        ImGui::TextWrapped("Compare pseudocode with Assembly, select an expression to inspect its source mapping, then follow calls or trace register origins. Check inferred types and names against the actual instructions.");
        if (ImGui::Button("Find a changing value")) ctx.requestedTab = "Memory Tools";
        ImGui::TextWrapped("Choose the intended process in Memory Tools. Scan a known value, change it in the program, then refine with Changed, Increased or Decreased. Recheck the value before investigating candidate storage addresses.");
        if (ImGui::Button("Investigate network behavior")) ctx.openCrackmeTriage(TriageWorkspaceView::NetworkTrail);
        ImGui::TextWrapped("Follow static endpoint and API references through Network Trail. Review coverage and unresolved stages. Use Server Watch explicitly on a matching attached target to observe calls; API success alone does not prove the reply was accepted.");
        ImGui::PopID();
    }

    if (ImGui::CollapsingHeader("Practice investigations")) ui::RenderPracticeInvestigations(ctx);

    if (ImGui::CollapsingHeader("Starting points", ImGuiTreeNodeFlags_DefaultOpen)) {
        ImGui::PushID("overview_starts");
        if (staticCursorValid_) {
            size_t available = 0;
            if (binary.ptrFromVA(staticCursorVA_, available) && available) {
                if (ImGui::SmallButton("Open current address")) {
                    mainView_ = 0;
                    navigateTo(ds::ImageVA{staticCursorVA_});
                }
                ImGui::SameLine();
                ImGui::TextDisabled("0x%llX", static_cast<unsigned long long>(staticCursorVA_));
            }
        }
        if (overview_.entryDeclared && !overview_.entryMapped)
            ImGui::TextColored(theme::col::warn(), "The declared entry has no file-backed destination.");
        else if (!overview_.entryDeclared)
            ImGui::TextDisabled("This image has no declared entry point. Symbols and executable sections can still be explored.");

        const bool canDecompile = ArchSupportsDecompiler(ctx.staticArch());
        const size_t shown = overviewMoreLeads_ ? overview_.leads.size() : std::min<size_t>(4, overview_.leads.size());
        for (size_t i = 0; i < shown; ++i) {
            const auto& lead = overview_.leads[i];
            ImGui::PushID(static_cast<int>(i));
            ImGui::Separator();
            ImGui::TextColored(lead.inferred ? theme::col::warn() : theme::col::accent(),
                               "%s", lead.label.c_str());
            ImGui::TextDisabled("0x%llX%s", static_cast<unsigned long long>(lead.va),
                                lead.inferred ? " | inferred candidate" : "");
            ImGui::TextWrapped("%s", lead.evidence.c_str());
            if (ImGui::SmallButton(lead.code ? "Assembly" : "Hex")) {
                mainView_ = lead.code ? 0 : 2;
                hexLastScrollValid_ = false;
                navigateTo(ds::ImageVA{lead.va});
            }
            if (lead.code && canDecompile) {
                wrapButton("Pseudocode");
                if (ImGui::SmallButton("Pseudocode")) {
                    mainView_ = 1;
                    navigateTo(ds::ImageVA{lead.va});
                }
            }
            wrapButton("References");
            if (ImGui::SmallButton("References")) startXrefSearch(ctx, lead.va, false);
            ImGui::PopID();
        }
        if (overview_.leads.empty())
            ImGui::TextWrapped("No mapped starting point is available. Inspect Hex or Imports, or review the raw mapping and architecture.");
        if (overview_.candidatesLimited)
            ImGui::TextDisabled("Showing a bounded selection. Browse Functions and Exports / Symbols for more.");
        if (overview_.leads.size() > 4) ImGui::Checkbox("More starting points", &overviewMoreLeads_);
        ImGui::PopID();
    }

    if (ImGui::CollapsingHeader("Analysis coverage", ImGuiTreeNodeFlags_DefaultOpen)) {
        const bool busy = ctx.staticAnalysis().bulkPending() || functionsDirty_;
        if (busy) {
            ImGui::TextDisabled("Analysis is running. Available results are ready to explore.");
        }
        const char* unavailable = busy ? "Result not available yet" : "Not available - use Analyze";
        if (ui::BeginDataTable("overview_coverage", 2, ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn("Analysis", ImGuiTableColumnFlags_WidthStretch, 1.0f);
            ImGui::TableSetupColumn("Coverage", ImGuiTableColumnFlags_WidthStretch, 2.0f);
            ImGui::TableNextRow(); ImGui::TableNextColumn(); ImGui::TextUnformatted("Function candidates");
            ImGui::TableNextColumn();
            if (functions) ImGui::Text("%zu discovered; boundaries may be inferred", functions->size());
            else ImGui::TextDisabled("%s", unavailable);
            ImGui::TableNextRow(); ImGui::TableNextColumn(); ImGui::TextUnformatted("File strings");
            ImGui::TableNextColumn();
            if (strings) ImGui::Text("%zu%s found", strings->size(), cache.stringsTruncated ? "+ (scan limited)" : "");
            else ImGui::TextDisabled("%s", unavailable);
            ImGui::TableNextRow(); ImGui::TableNextColumn(); ImGui::TextUnformatted("Cross-references");
            ImGui::TableNextColumn();
            if (xrefs) {
                ImGui::Text("%zu referenced addresses%s", xrefs->toTarget.size(), xrefs->complete ? "" : " (partial)");
                if (!xrefs->complete) ImGui::TextColored(theme::col::warn(), "%s", xrefs->incompleteReason());
            } else ImGui::TextDisabled("%s", unavailable);
            ui::EndDataTable();
        }
        if (codeData && codeData->imageRevision == binary.imageRevision()) {
            const auto& stats = codeData->stats;
            ImGui::TextWrapped("Executable-byte classification: %llu code, %llu data, %llu unknown out of %llu bytes.",
                static_cast<unsigned long long>(stats.codeBytes), static_cast<unsigned long long>(stats.dataBytes),
                static_cast<unsigned long long>(stats.unknownBytes), static_cast<unsigned long long>(stats.executableBytes));
            if (codeData->truncated) ImGui::TextColored(theme::col::warn(), "Partial classification: %s", codeData->truncationReason.c_str());
        }
        ImGui::BeginDisabled(busy);
        if (ImGui::SmallButton("Analyze")) analyzeFunctions(ctx);
        ImGui::EndDisabled();
        ImGui::TextDisabled("Counts describe available static evidence. Empty or partial results do not prove a behavior is absent.");
    }

    if (ImGui::CollapsingHeader("Follow evidence", ImGuiTreeNodeFlags_DefaultOpen)) {
        ImGui::PushID("overview_evidence");
        ImGui::TextWrapped("Strings reveal messages and identifiers. Imports reveal dependencies; references show where the image uses them.");
        // A bounded preview of loader records; xref lookup is constant-time and
        // does not decode, scan the image, or total the entire xref graph.
        const auto& imports = binary.imports();
        const size_t previewCount = std::min<size_t>(imports.size(), 6);
        for (size_t i = 0; i < previewCount; ++i) {
            const auto& import = imports[i];
            ImGui::PushID(static_cast<int>(i));
            ImGui::TextWrapped("%.120s%s%.160s", import.dll.c_str(), import.dll.empty() ? "" : "!", import.name.c_str());
            const auto* sources = xrefs && import.addressKnown ? xrefs->sources(import.iatVA) : nullptr;
            if (sources) ImGui::TextDisabled("%zu static reference(s)%s", sources->size(), xrefs->complete ? "" : " in a partial index");
            ImGui::BeginDisabled(!import.addressKnown);
            if (ImGui::SmallButton("References") && import.addressKnown) startXrefSearch(ctx, import.iatVA, false);
            ImGui::EndDisabled();
            if (!import.addressKnown) {
                ImGui::SameLine(); ImGui::TextDisabled("Address unresolved");
            }
            ImGui::PopID();
        }
        if (imports.empty()) ImGui::TextDisabled("No imports were recorded by the loader.");
        if (imports.size() > previewCount && ImGui::SmallButton("Browse all imports")) importsAction();

        const auto& runtime = ctx.staticRuntimeInfo();
        if (runtime.wrapperLikely) {
            ImGui::Separator();
            ImGui::TextColored(theme::col::warn(), "Possible runtime wrapper: %s", runtime.wrapperRuntime.c_str());
            ImGui::TextWrapped("%s", runtime.wrapperDetail.c_str());
        }
        if (ImGui::Button("Binary capabilities")) ctx.requestedTab = "Binary Tech";
        if (triage) {
            if (!triage->endpoints.empty() || !triage->apis.empty()) {
                wrapButton("Network trail");
                if (ImGui::Button("Network trail")) ctx.openCrackmeTriage(TriageWorkspaceView::NetworkTrail);
            }
            if (!triage->authorization.stateOperations.empty() ||
                !triage->authorization.flows.empty() || !triage->authorizationTrail.predicates.empty()) {
                wrapButton("Authorization trail");
                if (ImGui::Button("Authorization trail")) ctx.openCrackmeTriage(TriageWorkspaceView::Authorization);
            }
            if (!triage->completeness.complete)
                ImGui::TextColored(theme::col::warn(), "Partial trail analysis: %s", triage->completeness.reason.c_str());
        }
        ImGui::PopID();
    }
    ImGui::PopTextWrapPos();
    ImGui::PopStyleVar(2);
}

} // namespace ds
