#include "CommunicationsTab.h"
#include "../Core/ManagedDebugger.h"
#include "../Ui/Fonts.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "imgui.h"
#include <algorithm>
#include <cstdio>
#include <iterator>
#include <string_view>

namespace ds {
namespace {

bool ManagedSessionActive(ManagedState state) {
    return state == ManagedState::Starting || state == ManagedState::Running ||
           state == ManagedState::Paused || state == ManagedState::Stopping;
}

const char* ManagedStateLabel(ManagedState state) {
    switch (state) {
    case ManagedState::Starting: return "Starting";
    case ManagedState::Running: return "Running";
    case ManagedState::Paused: return "Paused";
    case ManagedState::Stopping: return "Stopping";
    case ManagedState::Ended: return "Ended";
    case ManagedState::Error: return "Error";
    default: return "Detached";
    }
}

std::vector<std::string> ManagedArguments(std::string_view text) {
    // Each line is one argument. Paths with spaces need no shell quoting, and
    // the adapter receives an array rather than a shell command string.
    std::vector<std::string> result;
    while (!text.empty()) {
        const size_t end = text.find('\n');
        std::string_view line = text.substr(0, end);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (!line.empty()) result.emplace_back(line);
        if (end == std::string_view::npos) break;
        text.remove_prefix(end + 1);
    }
    return result;
}

void ManagedWrappedStatus(const std::string& message, const ImVec4& color) {
    if (message.empty()) return;
    ImGui::PushTextWrapPos();
    ImGui::TextColored(color, "%s", message.c_str());
    ImGui::PopTextWrapPos();
}

} // namespace

void CommunicationsTab::renderManaged(AppContext& ctx) {
    const auto snapshot = ctx.managedDebugger.snapshot();
    if (!snapshot) return;
    const auto& snap = *snapshot;
    const float scale = theme::UiScale();
    const bool active = ManagedSessionActive(snap.state);
    if (active) ctx.wantContinuousRedraw = true;
    const bool paused = snap.state == ManagedState::Paused;
    const bool running = snap.state == ManagedState::Running;
    const bool transitioning = snap.state == ManagedState::Starting || snap.state == ManagedState::Stopping;
    const auto native = ctx.debug.snapshot();
    const bool nativeConflict = native.attached() || ctx.debug.lifecycleSnapshot().busy;

    if (managedSeenSession_ != snap.session || managedSeenStop_ != snap.stopEpoch) {
        managedSeenSession_ = snap.session;
        managedSeenStop_ = snap.stopEpoch;
        managedSelectedFrame_ = 0;
        managedVariableParents_.clear();
        managedVariableLocation_.clear();
        managedSourceCache_.clear();
        managedSourceLineOffsets_.clear();
        managedSourceScrollToLine_ = paused;
    }
    if (snap.selectedFrameId != managedSelectedFrame_) {
        managedSelectedFrame_ = snap.selectedFrameId;
        managedVariableParents_.clear();
        managedVariableLocation_.clear();
        managedSourceScrollToLine_ = true;
    }
    const ManagedFrame* selectedFrame = nullptr;
    for (const auto& frame : snap.frames)
        if (frame.id == snap.selectedFrameId) { selectedFrame = &frame; break; }

    auto queued = [&](bool accepted) {
        managedUiStatus_ = accepted ? "" :
            "The request was not queued. Check the current session state and try again.";
        return accepted;
    };

    ui::PanelHeader(".NET / C#", "Managed threads, source breakpoints and variables");
    char target[96]{};
    if (snap.processId)
        std::snprintf(target, sizeof(target), "PID %u%s", snap.processId,
            snap.attachedSession ? "  |  attached" : "  |  launched");
    ui::StatePill(ManagedStateLabel(snap.state),
        paused || transitioning ? theme::col::warn() :
        running ? theme::col::accent() :
        snap.state == ManagedState::Error ? theme::col::bad() : theme::col::muted(),
        target);
    if (active) {
        ui::SameLineIfFits(105.0f * scale);
        ImGui::BeginDisabled(!running);
        if (ImGui::Button("Pause##managed"))
            queued(ctx.managedDebugger.pause(snap.session, snap.selectedThreadId));
        ImGui::EndDisabled();
        ui::SameLineIfFits(115.0f * scale);
        ImGui::BeginDisabled(!paused || !snap.selectedThreadId);
        if (ImGui::Button("Continue##managed"))
            queued(ctx.managedDebugger.resume(snap.session, snap.stopEpoch, snap.selectedThreadId));
        ui::SameLineIfFits(100.0f * scale);
        if (ImGui::Button("Step Into##managed"))
            queued(ctx.managedDebugger.stepInto(snap.session, snap.stopEpoch, snap.selectedThreadId));
        ui::SameLineIfFits(105.0f * scale);
        if (ImGui::Button("Step Over##managed"))
            queued(ctx.managedDebugger.stepOver(snap.session, snap.stopEpoch, snap.selectedThreadId));
        ui::SameLineIfFits(100.0f * scale);
        if (ImGui::Button("Step Out##managed"))
            queued(ctx.managedDebugger.stepOut(snap.session, snap.stopEpoch, snap.selectedThreadId));
        ImGui::EndDisabled();
        ui::SameLineIfFits(110.0f * scale);
        ImGui::BeginDisabled(snap.state == ManagedState::Stopping);
        if (ImGui::Button(snap.attachedSession ? "Disconnect##managed" : "End launched target##managed"))
            queued(ctx.managedDebugger.disconnect(snap.session, !snap.attachedSession));
        ImGui::EndDisabled();
        ui::ItemTooltip(snap.attachedSession
            ? "Disconnect the managed debugger and leave the attached process running."
            : "End this debug session and terminate the process launched by the adapter. Closing DisasmStudio also ends a target launched by this adapter.");
    }
    ManagedWrappedStatus(snap.status, theme::col::muted());
    ManagedWrappedStatus(snap.error, theme::col::bad());
    ManagedWrappedStatus(snap.inspectionError, theme::col::warn());
    ManagedWrappedStatus(managedUiStatus_, theme::col::warn());

    auto applySourceBreakpoints = [&](const ManagedBreakpointDraft& file) {
        if (active) queued(ctx.managedDebugger.setBreakpoints(snap.session, file.path, file.lines));
    };
    auto renderBreakpointDrafts = [&] {
        ImGui::BeginDisabled(transitioning);
        ImGui::TextDisabled("Source path");
        ImGui::SetNextItemWidth(-1.0f);
        ImGui::InputTextWithHint("##managed_bp_path", "C:\\source\\Program.cs",
            managedBreakpointPath_, sizeof(managedBreakpointPath_));
        ImGui::SetNextItemWidth(95.0f * scale);
        ImGui::InputInt("Line##managed_bp_line", &managedBreakpointLine_, 0, 0);
        ui::SameLineIfFits(135.0f * scale);
        ImGui::BeginDisabled(!managedBreakpointPath_[0] || managedBreakpointLine_ < 1);
        if (ImGui::Button("Add breakpoint##managed")) {
            auto it = std::find_if(managedBreakpointDrafts_.begin(), managedBreakpointDrafts_.end(),
                [&](const auto& file) { return file.path == managedBreakpointPath_; });
            if (it == managedBreakpointDrafts_.end()) {
                if (managedBreakpointDrafts_.size() < 32) {
                    managedBreakpointDrafts_.push_back({managedBreakpointPath_, {}});
                    it = std::prev(managedBreakpointDrafts_.end());
                } else managedUiStatus_ = "At most 32 source files can be configured for breakpoints.";
            }
            if (it != managedBreakpointDrafts_.end() &&
                std::find(it->lines.begin(), it->lines.end(), managedBreakpointLine_) == it->lines.end()) {
                if (it->lines.size() < 256) {
                    it->lines.push_back(managedBreakpointLine_);
                    std::sort(it->lines.begin(), it->lines.end());
                    applySourceBreakpoints(*it);
                } else managedUiStatus_ = "A source file can have at most 256 configured breakpoints.";
            }
        }
        ImGui::EndDisabled();
        if (paused && selectedFrame && !selectedFrame->sourcePath.empty()) {
            ui::SameLineIfFits(130.0f * scale);
            if (ImGui::Button("Use current frame##managed")) {
                std::snprintf(managedBreakpointPath_, sizeof(managedBreakpointPath_), "%s",
                    selectedFrame->sourcePath.c_str());
                managedBreakpointLine_ = (std::max)(1, selectedFrame->line);
            }
        }
        if (ui::BeginDataTable("##managed_bp_drafts", 3,
                ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                ImVec2(0, 150.0f * scale))) {
            ImGui::TableSetupColumn("Configured source");
            ImGui::TableSetupColumn("Line", ImGuiTableColumnFlags_WidthFixed, 65.0f * scale);
            ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthFixed, 85.0f * scale);
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableHeadersRow();
            for (size_t f = 0; f < managedBreakpointDrafts_.size(); ++f) {
                auto& file = managedBreakpointDrafts_[f];
                ImGui::PushID(static_cast<int>(f));
                for (size_t i = 0; i < file.lines.size();) {
                    ImGui::PushID(file.lines[i]);
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextUnformatted(file.path.c_str());
                    ui::ItemTooltip(file.path.c_str());
                    ImGui::TableSetColumnIndex(1);
                    ImGui::Text("%d", file.lines[i]);
                    ImGui::TableSetColumnIndex(2);
                    const bool remove = ImGui::SmallButton("Remove");
                    ImGui::PopID();
                    if (remove) {
                        file.lines.erase(file.lines.begin() + static_cast<std::ptrdiff_t>(i));
                        applySourceBreakpoints(file); // Empty array clears this source's breakpoints.
                    } else ++i;
                }
                ImGui::PopID();
            }
            ui::EndDataTable();
        }
        std::erase_if(managedBreakpointDrafts_, [](const auto& file) { return file.lines.empty(); });
        ImGui::EndDisabled();
        ImGui::TextWrapped("Configured lines are requests. The adapter verifies source locations after symbols load.");
    };

    if (managedHadActiveSession_ != active) {
        managedHadActiveSession_ = active;
        ImGui::SetNextItemOpen(!active);
    }
    if (ImGui::CollapsingHeader("Session setup##managed",
            active ? ImGuiTreeNodeFlags_None : ImGuiTreeNodeFlags_DefaultOpen)) {
        ImGui::BeginDisabled(active);
        ImGui::TextWrapped("The bundled .NET debugger is ready to use. Build the target with matching portable PDB symbols and keep its C# sources available.");
        ImGui::TextDisabled("Adapter executable (optional override)");
        ImGui::SetNextItemWidth(-1.0f);
        ImGui::InputTextWithHint("##managed_adapter", "Bundled .NET debugger (optional override path)",
            managedAdapterPath_, sizeof(managedAdapterPath_));
        if (ImGui::RadioButton("Launch##managed", !managedAttachMode_)) managedAttachMode_ = false;
        ImGui::SameLine();
        if (ImGui::RadioButton("Attach to PID##managed", managedAttachMode_)) managedAttachMode_ = true;
        if (managedAttachMode_) {
            ImGui::SetNextItemWidth(150.0f * scale);
            ImGui::InputInt("Process ID##managed", &managedPid_, 0, 0);
            if (selProc_ >= 0 && selProc_ < static_cast<int>(procs_.size())) {
                ui::SameLineIfFits(220.0f * scale);
                if (ImGui::Button("Use selected native process##managed"))
                    managedPid_ = static_cast<int>(procs_[selProc_].pid);
            }
            ImGui::TextWrapped("The selected process must host a runtime supported by this adapter. Native and managed sessions cannot be active together.");
        } else {
            ImGui::TextDisabled("Managed program");
            ImGui::SetNextItemWidth(-1.0f);
            ImGui::InputTextWithHint("##managed_program", "C:\\app\\Example.dll or Example.exe",
                managedProgram_, sizeof(managedProgram_));
            ImGui::TextDisabled("Working directory (optional)");
            ImGui::SetNextItemWidth(-1.0f);
            ImGui::InputTextWithHint("##managed_cwd", "Adapter default when empty",
                managedCwd_, sizeof(managedCwd_));
            ImGui::TextDisabled("Arguments (one per line; blank lines ignored)");
            ImGui::InputTextMultiline("##managed_args", managedArgs_, sizeof(managedArgs_),
                ImVec2(-1, 65.0f * scale));
            ImGui::Checkbox("Stop at entry##managed", &managedStopAtEntry_);
            ImGui::TextWrapped("Launched targets end when this session or DisasmStudio closes. Use Attach to keep an existing process running after disconnect.");
        }
        ImGui::EndDisabled();
        if (!active && ImGui::TreeNode("Startup source breakpoints##managed")) {
            renderBreakpointDrafts();
            ImGui::TreePop();
        }
        if (nativeConflict)
            ManagedWrappedStatus("Disconnect the native debugger and wait for its pending operation to finish before starting .NET / C# debugging.", theme::col::warn());
        ImGui::BeginDisabled(active || nativeConflict ||
            (managedAttachMode_ ? managedPid_ <= 0 : !managedProgram_[0]));
        if (ui::AccentButton(managedAttachMode_ ? "Attach managed debugger##managed" : "Launch managed program##managed",
                theme::col::accent())) {
            ManagedConfig config;
            config.adapterPath = managedAdapterPath_;
            config.program = managedProgram_;
            config.cwd = managedCwd_;
            config.args = ManagedArguments(managedArgs_);
            config.processId = managedAttachMode_ ? static_cast<uint32_t>(managedPid_) : 0;
            config.stopAtEntry = managedStopAtEntry_;
            for (const auto& file : managedBreakpointDrafts_)
                if (!file.lines.empty()) config.breakpoints.push_back({file.path, file.lines});
            queued(managedAttachMode_ ? ctx.managedDebugger.attach(config) : ctx.managedDebugger.launch(config));
        }
        ImGui::EndDisabled();
    }

    if (!active && snap.session == 0) return;
    if (selectedFrame && paused)
        ui::KeyValueRow("Frame", "%s  |  %s:%d", selectedFrame->name.c_str(),
            selectedFrame->sourcePath.empty() ? "(source unavailable)" : selectedFrame->sourcePath.c_str(),
            selectedFrame->line);
    if (snap.droppedCommands || snap.droppedOutput)
        ImGui::TextColored(theme::col::warn(), "Dropped requests: %llu  |  Dropped output records: %llu",
            static_cast<unsigned long long>(snap.droppedCommands),
            static_cast<unsigned long long>(snap.droppedOutput));

    if (!ImGui::BeginTabBar("##managed_inspection")) return;
    const int requestedView = managedRequestedView_;
    managedRequestedView_ = -1;
    auto viewFlags = [&](int view) {
        return requestedView == view ? ImGuiTabItemFlags_SetSelected : ImGuiTabItemFlags_None;
    };
    if (ImGui::BeginTabItem("Source", nullptr, viewFlags(0))) {
        if (!paused) {
            ImGui::TextWrapped("Pause the target to inspect source at the current frame.");
        } else if (snap.sourceContent.empty()) {
            ImGui::TextWrapped("No source is available for this frame. Matching PDB symbols and the original source path are required.");
            if (selectedFrame && (!selectedFrame->sourcePath.empty() || selectedFrame->sourceReference > 0) &&
                ImGui::Button("Retry source##managed"))
                queued(ctx.managedDebugger.source(snap.session, snap.stopEpoch,
                    selectedFrame->sourcePath, selectedFrame->sourceReference));
        } else {
            ImGui::TextWrapped("%s", snap.sourcePath.c_str());
            if (snap.sourceTruncated) ImGui::TextColored(theme::col::warn(), "Source preview was truncated by the bounded reader.");
            if (managedSourceCache_ != snap.sourceContent) {
                managedSourceCache_ = snap.sourceContent;
                managedSourceLineOffsets_.clear();
                managedSourceLineOffsets_.push_back(0);
                for (size_t i = 0; i < managedSourceCache_.size(); ++i)
                    if (managedSourceCache_[i] == '\n' && i + 1 < managedSourceCache_.size())
                        managedSourceLineOffsets_.push_back(i + 1);
            }
            ImGui::BeginChild("##managed_source", ImVec2(0, 0), ImGuiChildFlags_Borders,
                ImGuiWindowFlags_HorizontalScrollbar);
            ui::PushMono();
            const float lineHeight = ImGui::GetTextLineHeightWithSpacing();
            const int currentLine = selectedFrame ? selectedFrame->line : 0;
            if (managedSourceScrollToLine_ && currentLine > 0) {
                ImGui::SetScrollY((std::max)(0.0f,
                    (currentLine - 1) * lineHeight - ImGui::GetWindowHeight() * 0.4f));
                managedSourceScrollToLine_ = false;
            }
            ImGuiListClipper clipper;
            clipper.Begin(static_cast<int>(managedSourceLineOffsets_.size()), lineHeight);
            while (clipper.Step()) {
                for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                    const size_t start = managedSourceLineOffsets_[i];
                    size_t end = i + 1 < static_cast<int>(managedSourceLineOffsets_.size())
                        ? managedSourceLineOffsets_[i + 1] : managedSourceCache_.size();
                    while (end > start && (managedSourceCache_[end - 1] == '\n' || managedSourceCache_[end - 1] == '\r')) --end;
                    if (i + 1 == currentLine) {
                        const auto position = ImGui::GetCursorScreenPos();
                        ImGui::GetWindowDrawList()->AddRectFilled(position,
                            ImVec2(position.x + ImGui::GetContentRegionAvail().x, position.y + lineHeight),
                            ImGui::ColorConvertFloat4ToU32(theme::col::pauseSurface()));
                    }
                    ImGui::TextColored(i + 1 == currentLine ? theme::col::warn() : theme::col::muted(), "%5d", i + 1);
                    ImGui::SameLine();
                    ImGui::TextUnformatted(managedSourceCache_.data() + start, managedSourceCache_.data() + end);
                }
            }
            ui::PopMono();
            ImGui::EndChild();
        }
        ImGui::EndTabItem();
    }
    if (ui::BeginCountTabItem("Call stack", snap.frames.size(), viewFlags(1))) {
        ImGui::TextWrapped("Select a managed frame to load its source, scopes and variables.");
        if (ui::BeginDataTable("##managed_frames", 3, ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                ImVec2(0, 0))) {
            ImGui::TableSetupColumn("Frame");
            ImGui::TableSetupColumn("Source");
            ImGui::TableSetupColumn("Line", ImGuiTableColumnFlags_WidthFixed, 60.0f * scale);
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableHeadersRow();
            ImGui::BeginDisabled(!paused);
            ImGuiListClipper clipper;
            clipper.Begin(static_cast<int>(snap.frames.size()));
            while (clipper.Step()) for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const auto& frame = snap.frames[i];
                ImGui::PushID(frame.id);
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                if (ImGui::Selectable(frame.name.c_str(), frame.id == snap.selectedFrameId,
                        ImGuiSelectableFlags_SpanAllColumns)) {
                    queued(ctx.managedDebugger.scopes(snap.session, snap.stopEpoch, frame.id));
                    managedSourceScrollToLine_ = true;
                }
                ui::ItemTooltip(frame.name.c_str());
                ImGui::TableSetColumnIndex(1);
                ImGui::TextUnformatted(frame.sourcePath.empty() ? "(unavailable)" : frame.sourcePath.c_str());
                ui::ItemTooltip(frame.sourcePath.c_str());
                ImGui::TableSetColumnIndex(2);
                if (frame.line > 0) ImGui::Text("%d", frame.line); else ImGui::TextDisabled("--");
                ImGui::PopID();
            }
            ImGui::EndDisabled();
            ui::EndDataTable();
        }
        ImGui::EndTabItem();
    }
    if (ui::BeginCountTabItem("Threads", snap.threads.size(), viewFlags(2))) {
        ImGui::BeginDisabled(!paused && !running);
        if (ImGui::Button("Refresh threads##managed")) queued(ctx.managedDebugger.threads(snap.session));
        ImGui::EndDisabled();
        if (ui::BeginDataTable("##managed_threads", 2, ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                ImVec2(0, 0))) {
            ImGui::TableSetupColumn("ID", ImGuiTableColumnFlags_WidthFixed, 90.0f * scale);
            ImGui::TableSetupColumn("Managed thread");
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableHeadersRow();
            ImGui::BeginDisabled(!paused);
            ImGuiListClipper clipper;
            clipper.Begin(static_cast<int>(snap.threads.size()));
            while (clipper.Step()) for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const auto& thread = snap.threads[i];
                ImGui::PushID(thread.id);
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                char label[48]{};
                std::snprintf(label, sizeof(label), "%d%s", thread.id,
                    thread.id == snap.stoppedThreadId ? " (stop)" : "");
                if (ImGui::Selectable(label, thread.id == snap.selectedThreadId,
                        ImGuiSelectableFlags_SpanAllColumns))
                    queued(ctx.managedDebugger.stackTrace(snap.session, snap.stopEpoch, thread.id));
                ImGui::TableSetColumnIndex(1);
                ImGui::TextUnformatted(thread.name.c_str());
                ui::ItemTooltip(thread.name.c_str());
                ImGui::PopID();
            }
            ImGui::EndDisabled();
            ui::EndDataTable();
        }
        ImGui::EndTabItem();
    }
    if (ui::BeginCountTabItem("Variables", snap.variables.size(), viewFlags(3))) {
        ImGui::BeginDisabled(!paused);
        for (size_t i = 0; i < snap.scopes.size(); ++i) {
            const auto& scope = snap.scopes[i];
            ImGui::PushID(static_cast<int>(i));
            if (i) ui::SameLineIfFits(150.0f * scale);
            ImGui::BeginDisabled(scope.variablesReference <= 0);
            if (ImGui::Button(scope.name.c_str()) &&
                queued(ctx.managedDebugger.variables(snap.session, snap.stopEpoch, scope.variablesReference))) {
                managedVariableParents_.clear();
                managedVariableLocation_ = scope.name;
            }
            ImGui::EndDisabled();
            if (scope.expensive) ui::ItemTooltip("The adapter marks this scope as expensive; values are fetched on request.");
            ImGui::PopID();
        }
        if (!managedVariableParents_.empty()) {
            if (ImGui::Button("Back##managed_variables")) {
                if (queued(ctx.managedDebugger.variables(snap.session, snap.stopEpoch, managedVariableParents_.back()))) {
                    managedVariableParents_.pop_back();
                    managedVariableLocation_.clear();
                }
            }
            ImGui::SameLine();
        }
        if (!managedVariableLocation_.empty()) ImGui::TextDisabled("%s", managedVariableLocation_.c_str());
        if (snap.scopes.empty()) ImGui::TextWrapped("Pause and select a frame to inspect its scopes.");
        if (ui::BeginDataTable("##managed_variables", 3, ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                ImVec2(0, 0))) {
            ImGui::TableSetupColumn("Name");
            ImGui::TableSetupColumn("Value");
            ImGui::TableSetupColumn("Type");
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableHeadersRow();
            ImGuiListClipper clipper;
            clipper.Begin(static_cast<int>(snap.variables.size()));
            while (clipper.Step()) for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const auto& variable = snap.variables[i];
                ImGui::PushID(i);
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                if (variable.variablesReference > 0) {
                    if (ImGui::Selectable(variable.name.c_str(), false)) {
                        if (managedVariableParents_.size() >= 64)
                            managedUiStatus_ = "Variable navigation is limited to 64 nested levels. Go back or select a scope to continue.";
                        else if (queued(ctx.managedDebugger.variables(snap.session, snap.stopEpoch, variable.variablesReference))) {
                            managedVariableParents_.push_back(snap.variablesReference);
                            managedVariableLocation_ = variable.name;
                        }
                    }
                    ui::ItemTooltip("Inspect this value's children.");
                } else ImGui::TextUnformatted(variable.name.c_str());
                ImGui::TableSetColumnIndex(1);
                ImGui::TextUnformatted(variable.value.c_str());
                ui::ItemTooltip(variable.value.c_str());
                ImGui::TableSetColumnIndex(2);
                ImGui::TextUnformatted(variable.type.c_str());
                ImGui::PopID();
            }
            ui::EndDataTable();
        }
        ImGui::EndDisabled();
        ImGui::EndTabItem();
    }
    if (ui::BeginCountTabItem("Breakpoints", snap.breakpoints.size(), viewFlags(4))) {
        renderBreakpointDrafts();
        ui::PanelHeader("Adapter locations");
        if (snap.breakpoints.empty())
            ImGui::TextWrapped("No source breakpoint locations have been reported by the adapter.");
        else if (ui::BeginDataTable("##managed_breakpoints", 4,
                ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY, ImVec2(0, 0))) {
            ImGui::TableSetupColumn("Source");
            ImGui::TableSetupColumn("Line", ImGuiTableColumnFlags_WidthFixed, 60.0f * scale);
            ImGui::TableSetupColumn("State", ImGuiTableColumnFlags_WidthFixed, 100.0f * scale);
            ImGui::TableSetupColumn("Adapter message");
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableHeadersRow();
            ImGuiListClipper clipper;
            clipper.Begin(static_cast<int>(snap.breakpoints.size()));
            while (clipper.Step()) for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const auto& bp = snap.breakpoints[i];
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::TextUnformatted(bp.path.c_str());
                ui::ItemTooltip(bp.path.c_str());
                ImGui::TableSetColumnIndex(1);
                if (bp.line > 0) ImGui::Text("%d", bp.line); else ImGui::TextDisabled("--");
                ImGui::TableSetColumnIndex(2);
                ImGui::TextColored(bp.verified ? theme::col::good() : theme::col::warn(), "%s",
                    bp.verified ? "Verified" : "Unverified");
                ImGui::TableSetColumnIndex(3);
                ImGui::TextUnformatted(bp.message.c_str());
                ui::ItemTooltip(bp.message.c_str());
            }
            ui::EndDataTable();
        }
        ImGui::EndTabItem();
    }
    if (ui::BeginCountTabItem("Output", snap.output.size(), viewFlags(5))) {
        ImGui::BeginChild("##managed_output", ImVec2(0, 0), ImGuiChildFlags_Borders,
            ImGuiWindowFlags_HorizontalScrollbar);
        ui::PushMono();
        for (const auto& line : snap.output) ImGui::TextUnformatted(line.c_str());
        ui::PopMono();
        ImGui::EndChild();
        ImGui::EndTabItem();
    }
    ImGui::EndTabBar();
}

} // namespace ds
